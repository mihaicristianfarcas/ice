import AppKit
import IceKit
import SwiftUI

/// Where the reader is, and what they see there.
///
/// Pages stack: the list of apps, then what is inside the line that was clicked, down to a single connection.
/// `pages` holds everything drawn, including a page on its way out. `depth` is where the reader is heading, so
/// going back in the middle of going forward just turns the motion around.
@Observable
final class Explorer {
    nonisolated enum Span: String, CaseIterable, Identifiable {
        case now, hour, day, week
        var id: String { rawValue }

        var length: TimeInterval {
            switch self {
            case .now: 300
            case .hour: 3_600
            case .day: 86_400
            case .week: 7 * 86_400
            }
        }

        var label: String {
            switch self {
            case .now: "Last 5 minutes"
            case .hour: "Last hour"
            case .day: "Last day"
            case .week: "Last week"
            }
        }
    }

    enum Kind: Hashable {
        case scope(LineBoard.Scope)
        case trace
    }

    struct Page: Identifiable {
        let id = UUID()
        let kind: Kind
        /// The line it grew out of, hidden in its list for as long as the page is drawn. Nil when it was opened
        /// from elsewhere, and then the page fades in where it stands.
        var line: LineBoard.Line?
        var top: CGFloat
        let title: String
        let iconPath: String?
        /// The list it came from, which decides what its row looked like.
        var origin = LineBoard.Scope.everything
        /// The time the bars of that list stand for. The line takes them along, and they drift on.
        var axis = BarAxis(start: .distantPast, width: 1)
        /// There, it was one of several lines of its app: all of them as one, which had the name.
        var group: LineBoard.Line?
        /// How much higher or lower than the line that name stood.
        var nameOffset: CGFloat = 0
    }

    /// A page as it is drawn. One that was on its way home when another line was opened still has to get there, so it
    /// keeps what its line showed.
    struct Drawn: Identifiable {
        struct Kept { let board: LineBoard, trace: Trace? }
        var page: Page
        let index: Int
        var kept: Kept?
        var id: UUID { page.id }
    }

    struct Trace {
        var flow: NetworkFlow
        var story: FlowStory
        var bars: [LineBar]
        var axis: BarAxis
        /// Connections between the same two ends, oldest first.
        var siblings: [UUID]
        let lookup: NetworkFlow?
        let seesLookups: Bool

        var position: Int { siblings.firstIndex(of: flow.id) ?? 0 }
    }

    /// Hourly totals. Hours that are over don't change, so only the last ones are read again.
    private nonisolated struct Totals: Sendable {
        private(set) var settled: [HourlyRollup]
        private(set) var recent: [HourlyRollup] = []
        /// Where `recent` begins.
        private(set) var edge = Date.distantPast

        init(_ rows: [HourlyRollup], now: Date) {
            settled = rows
            move(to: now)
        }

        mutating func update(_ rows: [HourlyRollup], now: Date) {
            recent = rows
            move(to: now)
        }

        /// The hour before this one still counts as recent: a connection is written a few seconds after it moved.
        private mutating func move(to now: Date) {
            let next = Date(timeIntervalSince1970: ((now.timeIntervalSince1970 / 3_600).rounded(.down) - 1) * 3_600)
            guard next > edge else { return }
            // Newest first, the way they are read. Copies of a part take only the room they need.
            func split(_ rows: [HourlyRollup]) -> (after: [HourlyRollup], before: [HourlyRollup]) {
                let place = rows.firstIndex { $0.hourDate < next } ?? rows.count
                return (Array(rows[..<place]), Array(rows[place...]))
            }
            if recent.isEmpty {
                (recent, settled) = split(settled)
            } else {
                let parts = split(recent)
                (recent, settled) = (parts.after, parts.before + settled)
            }
            edge = next
        }
    }

    /// Something said once, with a way to take it back.
    struct Receipt: Identifiable {
        let id = UUID()
        let text: String
        let undo: (() -> Void)?
    }

    // MARK: State

    private(set) var pages: [Page] = []
    /// Lines that are still landing in their list while another one has left it.
    private var landing: [Drawn] = []
    private(set) var depth = 0
    private(set) var boards: [LineBoard] = [.empty]
    private(set) var trace: Trace?
    private(set) var stop: FlowStory.StopKind?
    /// One request, or one packet, opened from inside the Talked stop.
    private(set) var exchangeID: UUID?
    private(set) var packetNumber: UInt64?
    /// Which way the last step along the line went, so its words can come from that side.
    private(set) var stepDirection = 0
    private(set) var filter: LineBoard.Filter = .all
    private(set) var span: Span = .now
    /// Looking at everything since a marked moment, instead of a fixed length of time.
    private(set) var mark: ForensicSnapshot?
    /// How far back the list of what there is to look at goes, when that is further than the span. Everything the menu bar’s
    /// mark stands for has a line in it, however long ago it was.
    private(set) var since: Date?
    private(set) var isLoading = false
    private(set) var receipt: Receipt?
    /// The highlighted row per list, moved with the arrow keys.
    private(set) var selection: [Int: String] = [:]
    /// The row under the pointer. There is one highlight: it goes to whichever of the two moved last.
    private(set) var pointed: String?

    var search = "" {
        didSet {
            guard search != oldValue else { return }
            resort()
        }
    }

    @ObservationIgnored private unowned let store: IceStore
    @ObservationIgnored private var orders: [Int: [String]] = [:]
    @ObservationIgnored private var history: [NetworkFlow] = []
    /// From when on `history` is complete. Nil when nothing was ever left out.
    @ObservationIgnored private var keptSince: Date?
    /// How much went where by the hour, when the lines reach back further than the connections do.
    @ObservationIgnored private var totals: Totals?
    @ObservationIgnored private var totalsTask: Task<Void, Never>?
    @ObservationIgnored private var historyTask: Task<Void, Never>?
    @ObservationIgnored private var refreshTask: Task<Void, Never>?
    @ObservationIgnored private var resortTask: Task<Void, Never>?
    /// A long history takes longer to fold, so it is folded less often. This keeps it to a fiftieth of one core.
    @ObservationIgnored private var restsUntil = ContinuousClock.now
    @ObservationIgnored private var receiptTask: Task<Void, Never>?
    @ObservationIgnored private var known: Set<String>?
    /// The open connection with what was said on it, when that is only in the record.
    @ObservationIgnored private var opened: NetworkFlow?
    @ObservationIgnored private var isVisible = true
    /// The history was let go of, because nobody has looked for a while.
    @ObservationIgnored private var isResting = false
    @ObservationIgnored private var restTask: Task<Void, Never>?
    /// Row positions in the window, written during layout and read on a click.
    @ObservationIgnored var rowTops: [String: CGFloat] = [:]
    /// The reader chose a span for the list of what there is to look at. It keeps to that until the list is asked for again.
    @ObservationIgnored private var isNarrowed = false
    /// The connection a notification was about, until the record was read.
    @ObservationIgnored private var wanted: (id: UUID, kind: AnomalyKind?)?
    /// Set while a page is on its way out, and cleared if it is called back.
    @ObservationIgnored private var leaving: UUID?
    /// Keys get a shorter move than clicks: whoever uses them already knows where things go.
    @ObservationIgnored private var isHurried = false

    init(store: IceStore) {
        self.store = store
    }

    var isAtTrace: Bool { depth > 0 && pages.indices.contains(depth - 1) && pages[depth - 1].kind == .trace }
    var level: Int { min(depth, boards.count - 1) }
    var isSearching: Bool { depth == 0 && !search.trimmingCharacters(in: .whitespaces).isEmpty }

    // MARK: Going in and out

    var drawn: [Drawn] { landing + pages.enumerated().map { Drawn(page: $1, index: $0) } }

    /// The lines of a list that are drawn by a page right now. With reduced motion nothing travels, so rows fade with their list.
    func away(from level: Int) -> Set<String> {
        guard !reducesMotion else { return [] }
        return Set(drawn.compactMap { $0.index == level ? $0.page.line?.id : nil })
    }

    func open(_ line: LineBoard.Line, at level: Int) {
        guard level == depth, boards.indices.contains(level) else { return }
        if leaving != nil, pages.indices.contains(level), pages[level].line?.id == line.id {
            // Its own page is still on the way home, so that turns around.
            dropPages(from: level + 1)
            selection[level] = line.id
            arrive(pages[level])
            return
        }
        if leaving != nil, !reducesMotion, pages.indices.contains(level), pages[level].line != nil {
            let page = pages[level], board = boards.indices.contains(level + 1) ? boards[level + 1] : .empty
            landing.append(Drawn(page: page, index: level, kept: .init(board: board, trace: page.kind == .trace ? trace : nil)))
        }
        dropClosedPages()
        let top = rowTops["\(level)|\(line.id)"] ?? 0
        switch line.opens {
        case .scope(let scope):
            guard scope != currentScope else { return }
            push(grown(from: line, at: level, Page(kind: .scope(scope), top: top, title: line.app.name, iconPath: line.app.path, origin: currentScope)))
        case .flow(let id):
            guard let flow = flow(id) else { return }
            show(flow)
            if filter == .flagged, level == 0, let flag = line.flag { stop = trace?.story.stop(for: flag) }
            push(grown(from: line, at: level, Page(kind: .trace, top: top, title: line.app.name, iconPath: line.app.path, origin: currentScope)))
        }
        selection[level] = line.id
    }

    /// What a page takes along from the line it grows out of, or goes home to.
    private func grown(from line: LineBoard.Line, at level: Int, _ page: Page) -> Page {
        var page = page
        (page.line, page.axis, page.group, page.nameOffset) = (line, boards[level].axis, nil, 0)
        for group in boards[level].lines where group.rows.count > 1 {
            guard let place = group.rows.firstIndex(where: { $0.id == line.id }) else { continue }
            page.group = group
            page.nameOffset = (CGFloat(group.rows.count) / 2 - CGFloat(place) - 0.5) * LineGeometry.rowHeight
        }
        return page
    }

    /// The name of an app goes with the line that was opened last, when another one of its lines is still landing.
    func hasName(_ page: Page) -> Bool {
        guard let group = page.group else { return true }
        return drawn.last { $0.page.group?.id == group.id }?.id == page.id
    }

    /// The name in front of several lines: everywhere the app goes.
    func openApp(of line: LineBoard.Line) {
        guard depth == 0 else { return }
        enter(.app(line.app.id), title: line.app.name, icon: line.app.path)
    }

    /// Opens one connection from outside the list: a notification, the menu bar, a question. With a warning, at the stop
    /// that tells about it.
    func open(flowID: UUID, at kind: AnomalyKind? = nil) {
        guard let flow = flow(flowID) else { return }
        dropClosedPages()
        if isAtTrace { pages.removeLast(); depth -= 1 }
        show(flow)
        if let flag = flow.anomalies.first(where: { $0.kind == kind }) { stop = trace?.story.stop(for: flag) }
        push(Page(kind: .trace, line: nil, top: 0, title: trace?.story.app.name ?? "", iconPath: nil))
    }

    /// From a notification: to the connection it was about, or to the list of what there is to look at. That can be hours
    /// old, and gone from memory. Then the list reaches back to it, and the connection opens once the record was read.
    func look(at flowID: UUID?, kind: AnomalyKind?, since start: Date) {
        store.setup.leave()
        if let flowID, flow(flowID) != nil { return open(flowID: flowID, at: kind) }
        wanted = flowID.map { ($0, kind) }
        goHome(filter: .flagged)
        reachBack(to: start)
        loadHistory()
    }

    /// A click can launch Ice, and then it comes before the record is open.
    func recordOpened() { if wanted != nil { loadHistory() } }

    private func openWanted() {
        guard let (id, kind) = wanted, store.hasRecord else { return }
        wanted = nil
        open(flowID: id, at: kind)
    }

    /// The ends of a line are doors: the app leads to everywhere it goes, the site to everything that goes there.
    func openApp() {
        guard let app = trace?.story.app else { return }
        enter(.app(app.id), title: app.name, icon: app.path)
    }

    func openSite() {
        guard let site = trace?.story.site else { return }
        enter(.site(site.id), title: site.name, icon: nil)
    }

    private func enter(_ scope: LineBoard.Scope, title: String, icon: String?) {
        // Already came through there, so this is the way back.
        if let index = pages.firstIndex(where: { $0.kind == .scope(scope) }), index < depth {
            back(to: index + 1)
            return
        }
        dropClosedPages()
        pages.removeAll()
        landing.removeAll()
        depth = 0
        boards = [boards[0]]
        push(Page(kind: .scope(scope), line: nil, top: 0, title: title, iconPath: icon))
    }

    private func push(_ page: Page) {
        dropClosedPages()
        leaving = nil
        if case .scope(let scope) = page.kind {
            let level = pages.count + 1
            orders[level] = nil
            boards = Array(boards.prefix(level)) + [arranged(board(scope: scope), at: level)]
        }
        pages.append(page)
        pointed = nil
        // The page draws itself at the row first, then `arrive()` sets it moving.
    }

    /// Called once a page is on screen at its starting place.
    func arrive(_ page: Page) {
        guard pages.last?.id == page.id, depth < pages.count else { return }
        leaving = nil
        withAnimation(motion) { depth = pages.count }
        isHurried = false
    }

    private var motion: Animation { isHurried || reducesMotion ? Theme.enter : Theme.move }
    var reducesMotion: Bool { Theme.reducesMotion }

    /// Esc: closes the innermost thing first.
    func back(hurried: Bool = false) {
        isHurried = hurried
        defer { isHurried = false }
        if exchangeID != nil || packetNumber != nil {
            exchangeID = nil
            packetNumber = nil
        } else if isAtTrace, stop != nil {
            go(to: nil)
        } else if depth > 0 {
            back(to: depth - 1)
        } else if !search.isEmpty {
            search = ""
        } else if filter != .all {
            show(filter: .all)
        } else {
            selection[0] = nil
        }
    }

    private func back(to target: Int) {
        // The list kept up in the meantime, so the line goes home to where its row is now.
        if pages.indices.contains(target), let line = pages[target].line, boards.indices.contains(target) {
            pages[target] = grown(from: boards[target].rows.first { $0.id == line.id } ?? line, at: target, pages[target])
            pages[target].top = rowTops["\(target)|\(line.id)"] ?? pages[target].top
        }
        let token = UUID(), closed = pages.indices.contains(target) ? pages[target].id : nil
        leaving = token
        // Not when it is logically complete: the line is still a few points away then, and would jump the rest.
        withAnimation(motion, completionCriteria: .removed) {
            depth = target
        } completion: { [weak self] in
            guard let self else { return }
            self.landing.removeAll { $0.id == closed }
            guard self.leaving == token else { return }
            self.leaving = nil
            self.dropClosedPages()
        }
        refresh()
    }

    private func dropClosedPages() { dropPages(from: depth) }

    private func dropPages(from index: Int) {
        guard pages.count > index else { return }
        let closedTrace = pages[index...].contains { $0.kind == .trace }
        pages.removeLast(pages.count - index)
        boards = Array(boards.prefix(max(1, pages.count { $0.kind != .trace } + 1)))
        if closedTrace {
            trace = nil
            opened = nil
            stop = nil
            exchangeID = nil
            packetNumber = nil
        }
    }

    // MARK: Along the line

    func go(to kind: FlowStory.StopKind?) {
        let kinds = trace?.story.stops.map(\.kind) ?? []
        let from = stop.flatMap(kinds.firstIndex) ?? -1
        let to = kind.flatMap(kinds.firstIndex) ?? -1
        stepDirection = kind == nil || stop == nil ? 0 : (to - from).signum()
        stop = kind
        exchangeID = nil
        packetNumber = nil
    }

    func stepStop(_ delta: Int) {
        guard let kinds = trace?.story.stops.map(\.kind), !kinds.isEmpty else { return }
        guard let stop, let index = kinds.firstIndex(of: stop) else {
            go(to: delta > 0 ? kinds.first : kinds.last)
            stepDirection = delta
            return
        }
        guard kinds.indices.contains(index + delta) else { return }
        go(to: kinds[index + delta])
    }

    /// To the connection before or after, between the same two ends.
    func stepConnection(_ delta: Int) {
        guard let trace else { return }
        let next = trace.position + delta
        guard trace.siblings.indices.contains(next), let flow = flow(trace.siblings[next]) else { return }
        show(flow)
        if let stop, self.trace?.story.stop(stop) == nil { self.stop = nil }
        exchangeID = nil
        packetNumber = nil
    }

    /// What is under the line right now. When it changes, something new fades in.
    func opened(in trace: Trace) -> [String?] { [trace.flow.id.uuidString, stop.map { "\($0)" }, exchangeID?.uuidString, packetNumber.map(String.init)] }

    func open(exchange id: UUID?) { exchangeID = id }
    func open(packet number: UInt64?) { packetNumber = number }

    // MARK: Lists

    func goHome(filter: LineBoard.Filter) {
        store.setup.leave()
        if depth > 0 {
            isHurried = true
            back(to: 0)
            isHurried = false
        }
        show(filter: filter)
    }

    /// Every connection behind the lines on screen, or just the one that is open. For export.
    var shownFlows: [NetworkFlow] {
        if isAtTrace, let trace { return [trace.flow] }
        let ids = Set(boards[level].lines.flatMap(\.flowIDs))
        return allFlows.filter { ids.contains($0.id) }.sorted { $0.startedAt < $1.startedAt }
    }

    /// The last five minutes, whatever the window is showing. Only worked out while the menu is open.
    private(set) var recent = LineBoard.empty

    func openRecent(_ line: LineBoard.Line) {
        store.setup.leave()
        switch line.opens {
        case .flow(let id): open(flowID: id)
        case .scope(let scope): enter(scope, title: line.app.name, icon: line.app.path)
        }
    }

    func refreshRecent() {
        let now = Date(), flows = store.liveFlows
        let end = BarAxis.end(of: now, step: Span.now.length / Double(LineBoard.barCount))
        recent = LineBoard(flows: flows, from: end.addingTimeInterval(-Span.now.length), to: end, isClock: true, findings: Findings(in: flows))
    }

    func show(filter: LineBoard.Filter) {
        guard filter != self.filter || !search.isEmpty || isNarrowed else { return }
        self.filter = filter
        isNarrowed = false
        // Before the search goes, which already draws the list.
        let isLonger = reachBack()
        search = ""
        selection[0] = nil
        if isLonger { return loadHistory() }
        let wasLoading = isLoading, isShorter = filter != .flagged && since != nil
        if isShorter { forgetReach() }
        resort()
        if isShorter, wasLoading { loadHistory() }
    }

    func show(span: Span) {
        guard span != self.span || mark != nil || since != nil else { return }
        // "New" was asked of the mark, not of the hour or day chosen now.
        if mark != nil, filter == .new { filter = .all }
        self.span = span
        mark = nil
        since = nil
        isNarrowed = filter == .flagged
        loadHistory()
    }

    func show(since mark: ForensicSnapshot) {
        self.mark = mark
        since = nil
        isNarrowed = false
        filter = .new
        loadHistory()
    }

    /// Something to look at that isn’t in its list, because it is older than the span or just grew older than that, gets in
    /// there. The list only ever reaches further back while it is open, so its bars don’t jump to and fro.
    private func reachBack() -> Bool {
        guard filter == .flagged, !isNarrowed, let oldest = Findings(in: store.liveFlows).since else { return false }
        // Lines move on by whole bars, so the first one is about to go.
        let bar = spanReach / Double(LineBoard.barCount)
        guard oldest < since ?? mark?.createdAt ?? Date().addingTimeInterval(bar - spanReach) else { return false }
        reachBack(to: oldest)
        return true
    }

    private func reachBack(to date: Date) {
        let start = min(date.addingTimeInterval(-60), Date().addingTimeInterval(-spanReach), since ?? .distantFuture)
        // A whole minute, which is what it says above the list.
        since = Date(timeIntervalSince1970: (start.timeIntervalSince1970 / 60).rounded(.down) * 60)
    }

    /// Lets go of what only the longer list needed.
    private func forgetReach() {
        since = nil
        let start = Date().addingTimeInterval(-spanReach)
        history = span == .now && mark == nil ? [] : history.filter { $0.lastActivityAt >= start }
        guard !usesTotals else { return }
        totalsTask?.cancel()
        totalsTask = nil
        totals = nil
    }

    /// Back to an empty page, after the history was cleared.
    func forget() {
        historyTask?.cancel()
        pages.removeAll()
        landing.removeAll()
        depth = 0
        boards = [.empty]
        trace = nil
        stop = nil
        history = []
        keptSince = nil
        since = nil
        if totals != nil { totals = Totals([], now: Date()) }
        selection = [:]
        isLoading = false
        resort()
    }

    /// The connections themselves go back about a day.
    private var usesTotals: Bool { reach > Span.day.length }

    /// How far back the lines reach, in seconds.
    var reach: TimeInterval { max(spanReach, since.map { Date().timeIntervalSince($0) } ?? 0) }

    /// How far back the span reaches, or the mark. The counts above the list are about that.
    private var spanReach: TimeInterval {
        guard let mark else { return span.length }
        return min(max(60, Date().timeIntervalSince(mark.createdAt)), Span.week.length)
    }

    var spanLabel: String { since.map { "Since \(PlainWords.start($0))" } ?? mark.map { "Since \($0.name)" } ?? span.label }
    /// The same inside a sentence.
    var spanWords: String {
        since.map { "since \(PlainWords.start($0))" } ?? mark.map { "since \($0.name)" } ?? "in the \(span.label.lowercased())"
    }

    func moveSelection(_ delta: Int) {
        let lines = boards[level].rows
        guard !lines.isEmpty else { return }
        let current = (selection[level] ?? pointed).flatMap { id in lines.firstIndex { $0.id == id } }
        let next = current.map { min(max($0 + delta, 0), lines.count - 1) } ?? (delta > 0 ? 0 : lines.count - 1)
        selection[level] = lines[next].id
        pointed = nil
        Highlight.keysMoved()
    }

    /// The pointer is on a row that is there. One that went away under it can't say that the pointer left.
    private var isPointing: Bool { isCutting || pointed.map { id in boards[level].rows.contains { $0.id == id } } ?? false }

    /// The pointer is being dragged across the lines, and then no row hears of it.
    @ObservationIgnored var isCutting = false

    /// The connections behind a line.
    func flows(of line: LineBoard.Line) -> [NetworkFlow] {
        let ids = Set(line.flowIDs)
        return allFlows.filter { ids.contains($0.id) }
    }

    /// The pointer came to a row, or left the one it was on.
    func point(at id: String, isInside: Bool, level: Int) {
        if isInside, pointed != id {
            pointed = id
            if selection[level] != id { selection[level] = nil }
        } else if !isInside, pointed == id {
            pointed = nil
        }
    }

    func openSelection() {
        isHurried = true
        // Return came before the list caught up with the last key.
        if resortTask != nil { resort(waits: true) }
        let lines = boards[level].rows
        let line = lines.first { $0.id == selection[level] } ?? (isSearching ? lines.first : nil)
        if let line { open(line, at: level) } else { isHurried = false }
    }

    /// New question, new order. While the question stays the same, rows stay where they are.
    private func resort(waits: Bool = false) {
        orders[0] = nil
        // A refresh that is still being worked out answers the question before this one.
        refreshTask?.cancel()
        refreshTask = nil
        resortTask?.cancel()
        resortTask = nil
        guard history.count > 3_000, !waits else {
            boards[0] = arranged(board(scope: .everything), at: 0)
            return
        }
        // Too many to fold between two key presses, so the list follows a moment later.
        let request = Request(self, scope: .everything)
        resortTask = Task { [weak self] in
            let board = await Self.fold(request)
            guard let self, !Task.isCancelled else { return }
            self.resortTask = nil
            self.orders[0] = nil
            self.boards[0] = self.arranged(board, at: 0)
        }
    }

    // MARK: Keeping up

    /// Runs on the store's once-a-second beat while a window can be seen, and whenever something changed.
    func refresh(onBeat: Bool = false) {
        if isAtTrace, let trace, let flow = flow(trace.flow.id) { show(flow) }
        guard refreshTask == nil, resortTask == nil, !isLoading, !isResting, !onBeat || restsUntil <= .now else { return }
        if reachBack() { return loadHistory() }
        let request = Request(self)
        let level = self.level
        refreshTask = Task { [weak self] in
            let began = ContinuousClock.now
            let board = await Self.fold(request)
            guard let self, !Task.isCancelled else { return }
            self.refreshTask = nil
            guard !self.isResting else { return }
            self.restsUntil = .now + (.now - began) * 50
            // The reader moved on while this was being worked out.
            if level == self.level, !self.isLoading, self.boards.indices.contains(level), request.matches(self) {
                let next = self.arranged(board, at: level)
                if self.boards[level] != next { self.boards[level] = next }
            }
        }
    }

    private nonisolated struct Request: Sendable {
        let live: [NetworkFlow]
        let history: [NetworkFlow]
        let scope: LineBoard.Scope
        let filter: LineBoard.Filter
        let search: String
        let now: Date
        let spanReach: TimeInterval
        let mark: Date?
        let since: Date?
        let known: Set<String>?
        /// Ice keeps a limited number of connections. When they don't reach back as far as was asked, the lines
        /// cover what there is, instead of crowding it into their last few bars.
        let fitsRecord: Bool
        let keptSince: Date?
        let totals: Totals?
        let spanUsesTotals: Bool
        let branching: LineBoard.Branching
        let policy: FirewallPolicy

        @MainActor init(_ explorer: Explorer, scope: LineBoard.Scope? = nil) {
            let current = scope ?? explorer.currentScope
            live = explorer.store.liveFlows
            history = explorer.history
            self.scope = current
            filter = current == .everything ? explorer.filter : .all
            search = current == .everything ? explorer.search : ""
            now = Date()
            spanReach = explorer.spanReach
            mark = explorer.mark?.createdAt
            since = explorer.since
            known = explorer.known
            fitsRecord = explorer.mark != nil || explorer.span != .now
            keptSince = explorer.keptSince
            totals = explorer.totals
            spanUsesTotals = explorer.spanReach > Span.day.length
            policy = explorer.store.firewallPolicy
            // While the question is the same, the lines of an app keep their places too.
            let shown = explorer.orders[0] == nil ? [] : explorer.boards[0].lines.map { ($0.id, $0.branches.filter { !$0.isRest }.map(\.id)) }
            branching = LineBoard.Branching(limit: search.isEmpty ? LineBoard.Branching.most : LineBoard.Branching.mostFound, shown: Dictionary(shown, uniquingKeysWith: { first, _ in first }), raises: !explorer.isPointing)
        }

        @MainActor func matches(_ explorer: Explorer) -> Bool {
            scope == explorer.currentScope && (scope != .everything || (filter == explorer.filter && search == explorer.search))
        }

        var board: LineBoard {
            let flows = Explorer.merge(live, history), findings = Findings(in: live, among: flows)
            let asked = mark ?? now.addingTimeInterval(-spanReach)
            let isLonger = since.map { $0 < asked } ?? false
            func board(from start: Date, atLeast: Date? = nil, isFixed: Bool, fitsRecord: Bool, totals: Totals?) -> LineBoard {
                if let totals { return self.board(flows, findings, [totals.recent, totals.settled], from: start, atLeast: atLeast) }
                return self.board(flows, findings, from: start, atLeast: atLeast, isFixed: isFixed, fitsRecord: fitsRecord)
            }
            guard isLonger, let since else { return board(from: asked, isFixed: mark != nil, fitsRecord: fitsRecord, totals: totals) }
            // The totals are written a little later than a finding is made, and must not cut it off.
            let longer = board(from: since, atLeast: Findings(in: flows).since, isFixed: true, fitsRecord: true, totals: totals)
            guard scope == .everything, search.isEmpty else { return longer }
            // The words above the list still count what the span has.
            return longer.counting(like: board(from: asked, isFixed: mark != nil, fitsRecord: fitsRecord, totals: spanUsesTotals ? totals : nil))
        }

        private func board(_ flows: [NetworkFlow], _ findings: Findings, from asked: Date, atLeast: Date?, isFixed: Bool, fitsRecord: Bool) -> LineBoard {
            let recorded = fitsRecord ? keptSince ?? flows.lazy.map(\.startedAt).min() ?? asked : asked, oldest = min(recorded, atLeast ?? recorded)
            let first = max(asked, min(oldest, now.addingTimeInterval(-Span.now.length)))
            // Steps, not a slide: bars keep their place until the next one begins.
            let bars = Double(LineBoard.barCount), length = now.timeIntervalSince(first)
            let step = fitsRecord ? max(1, (length / bars).rounded(.up)) : length / bars
            let end = BarAxis.end(of: now, step: step), isClock = !isFixed && first == asked
            let start = isClock ? end.addingTimeInterval(-step * bars) : first
            return LineBoard(flows: flows, scope: scope, filter: filter, search: search, from: start, to: end, isClock: isClock, known: known, findings: findings, branching: branching, policy: policy)
        }

        /// Totals know the hour and nothing finer, so every bar is a number of whole hours.
        private func board(_ flows: [NetworkFlow], _ findings: Findings, _ totals: [[HourlyRollup]], from asked: Date, atLeast: Date?) -> LineBoard {
            let recorded = totals.lazy.joined().map(\.hourDate).min() ?? now, oldest = min(recorded, atLeast ?? recorded)
            // At least a day. An hour stretched across half the line would look like it went on for days.
            let first = max(asked, min(oldest, now.addingTimeInterval(-Span.day.length)))
            let hours = (now.timeIntervalSince(first) / 3_600).rounded(.up)
            let step = (hours / Double(LineBoard.barCount)).rounded(.up) * 3_600
            let end = Date(timeIntervalSince1970: (now.timeIntervalSince1970 / step).rounded(.up) * step)
            let bars = (end.timeIntervalSince(first) / step).rounded(.up)
            return LineBoard(
                flows: flows, totals: totals, scope: scope, filter: filter, search: search,
                from: end.addingTimeInterval(-bars * step), to: end, bars: Int(bars), known: known, findings: findings, branching: branching, policy: policy
            )
        }
    }

    @concurrent private nonisolated static func fold(_ request: Request) async -> LineBoard { request.board }

    private var currentScope: LineBoard.Scope {
        guard level > 0, pages.indices.contains(level - 1), case .scope(let scope) = pages[level - 1].kind else { return .everything }
        return scope
    }

    private func board(scope: LineBoard.Scope) -> LineBoard { Request(self, scope: scope).board }

    /// Known rows keep their order, and new ones join below them. What is worth a look goes to the top, as soon as the
    /// pointer isn't on a row.
    private func arranged(_ board: LineBoard, at level: Int) -> LineBoard {
        guard let order = orders[level] else {
            orders[level] = board.lines.map(\.id)
            return board
        }
        let next = board.arranged(like: order, raises: !isPointing)
        let present = Set(next.lines.map(\.id))
        // Ids that are gone for now keep their place in case they return.
        orders[level] = next.lines.map(\.id) + order.filter { !present.contains($0) }
        return next
    }

    private var allFlows: [NetworkFlow] { Self.merge(store.liveFlows, history) }

    private nonisolated static func merge(_ live: [NetworkFlow], _ history: [NetworkFlow]) -> [NetworkFlow] {
        guard !history.isEmpty else { return live }
        let ids = Set(live.map(\.id))
        return live + history.filter { !ids.contains($0.id) }
    }

    /// Connections about to leave the store's memory. A longer span is still showing them.
    func keep(_ leaving: [NetworkFlow]) {
        guard mark != nil || since != nil || span != .now, !isLoading, !isResting else { return }
        let ids = Set(leaving.map(\.id)), start = Date().addingTimeInterval(-reach)
        history.removeAll { ids.contains($0.id) || $0.lastActivityAt < start }
        history.append(contentsOf: leaving)
        // A window left open for days doesn't hold more than the record does.
        let limit = 2 * IceStore.keptConnections
        if history.count > limit + limit / 10 {
            history.sort { $0.startedAt > $1.startedAt }
            history.removeLast(history.count - limit)
        }
    }

    /// More was written to the hourly totals.
    func totalsChanged() {
        guard let edge = totals?.edge, totalsTask == nil, !isLoading else { return }
        totalsTask = Task { [weak self, store] in
            let now = Date(), rows = await store.recordedTotals(since: edge)
            guard !Task.isCancelled, let self else { return }
            self.totalsTask = nil
            self.totals?.update(rows, now: now)
            self.refresh(onBeat: true)
        }
    }

    private func flow(_ id: UUID) -> NetworkFlow? {
        store.liveFlow(id) ?? history.first { $0.id == id }
    }

    private func show(_ shown: NetworkFlow) {
        var flow = shown
        if flow.isAbridged {
            if let opened, opened.id == flow.id {
                flow.httpExchanges = opened.httpExchanges
                flow.payloadChunks = opened.payloadChunks
                flow.isAbridged = false
            } else {
                openContents(of: flow)
            }
        }
        let isSame = trace?.flow.id == flow.id
        if isSame, trace?.flow == flow, flow.state != .active { return }
        // Once open, only what is live can still change. The rest was looked through on the way in.
        let before = isSame ? trace : nil
        let flows = before == nil ? allFlows : store.liveFlows
        let now = Date(), lookups = LookupIndex(flows)
        let lookup = lookups.lookup(for: flow) ?? before?.lookup
        let seesLookups = !lookups.isEmpty || before?.seesLookups == true
        let known = before?.siblings ?? [], knownIDs = Set(known)
        trace = Trace(
            flow: flow,
            story: FlowStory(flow: flow, lookup: lookup, seesLookups: seesLookups, now: now),
            bars: LineBar.bars(of: flow, count: 64, now: now), axis: LineBar.axis(of: flow, count: 64, now: now),
            siblings: known + LineBoard.siblings(of: flow, in: flows).map(\.id).filter { !knownIDs.contains($0) },
            lookup: lookup, seesLookups: seesLookups
        )
        if !isSame, depth == 0 || !isAtTrace { stop = nil }
    }

    private func openContents(of flow: NetworkFlow) {
        Task { [weak self, store] in
            guard let whole = await store.withContents([flow]).first, !whole.isAbridged, let self, trace?.flow.id == flow.id else { return }
            opened = whole
            show(self.flow(flow.id) ?? flow)
        }
    }

    /// A day of connections is a lot to hold for a window nobody can see. It goes after two minutes, and is read again when
    /// the window is back. The lines stay, so there is something to look at right away.
    func setVisible(_ isVisible: Bool) {
        guard isVisible != self.isVisible else { return }
        self.isVisible = isVisible
        // A window that goes away under the pointer doesn't hear that it left.
        if !isVisible { pointed = nil }
        restTask?.cancel()
        restTask = nil
        if isVisible {
            if isResting {
                // Time went on, and with it what there is to look at. Unless the window opens for a notification.
                if wanted == nil { since = nil }
                _ = reachBack()
                loadHistory()
            } else {
                totalsChanged()
            }
            refresh()
        } else if !history.isEmpty || totals != nil {
            restTask = Task { [weak self] in
                try? await Task.sleep(for: .seconds(120), tolerance: .seconds(10))
                guard !Task.isCancelled, let self else { return }
                historyTask?.cancel()
                totalsTask?.cancel()
                totalsTask = nil
                isLoading = false
                history = []
                totals = nil
                isResting = true
                malloc_zone_pressure_relief(nil, 0)
            }
        }
    }

    func loadHistory() {
        isResting = false
        historyTask?.cancel()
        totalsTask?.cancel()
        totalsTask = nil
        let length = reach, spanLength = spanReach, mark = mark, usesTotals = usesTotals
        isLoading = true
        historyTask = Task { [weak self, store] in
            let end = Date(), start = end.addingTimeInterval(-length)
            let record = length > Span.now.length ? await store.recordedFlows(from: start, to: end) : ([], nil)
            let totals = usesTotals ? Totals(await store.recordedTotals(since: start), now: end) : nil
            let known = if let mark { LineBoard.known(from: mark) } else { await store.knownPairs(before: end.addingTimeInterval(-spanLength)) }
            guard !Task.isCancelled, let self else { return }
            self.history = record.0
            self.keptSince = record.1
            self.totals = totals
            self.known = known
            self.isLoading = false
            self.resort()
            self.openWanted()
        }
    }

    // MARK: Saying what happened

    func say(_ text: String, undo: (() -> Void)? = nil) {
        receiptTask?.cancel()
        receipt = Receipt(text: text, undo: undo)
        receiptTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(6))
            guard !Task.isCancelled else { return }
            self?.receipt = nil
        }
    }

    func undoReceipt() {
        receipt?.undo?()
        receiptTask?.cancel()
        receipt = nil
    }
}

import IceKit
import SwiftUI

/// The lines at one level. They step aside when one of them opens and are back where they were when it closes.
struct LineList: View {
    let store: IceStore
    let level: Int
    let width: CGFloat
    var scope: LineBoard.Scope = .everything

    @State private var cutter = Cutter()
    @GestureState private var isHeld = false

    private var explorer: Explorer { store.explorer }

    /// As far as a click never goes, so that one that slips still opens its line.
    private var cutting: some Gesture {
        DragGesture(minimumDistance: Theme.near, coordinateSpace: .named(Highlight.space))
            .updating($isHeld) { _, isHeld, _ in isHeld = true }
            .onChanged { hand in
                explorer.isCutting = true
                cutter.move(from: hand.startLocation, to: hand.location) { Cut($0, flows: explorer.flows(of: $0)) }
            }
            .onEnded { _ in
                explorer.isCutting = false
                let (cuts, hasRefused) = cutter.end()
                if !cuts.isEmpty { store.cut(cuts) { cutter.mend() } }
                else if hasRefused { explorer.say(Self.refusal) }
            }
    }

    private func change(_ line: LineBoard.Line) {
        if line.isCut { return store.allow(line) }
        guard let cut = Cut(line, flows: explorer.flows(of: line)) else { return explorer.say(Self.refusal) }
        cutter.cut(line)
        store.cut([cut]) { cutter.mend() }
    }

    private static let refusal = "Ice can only cut a line that leads to one site or address."

    var body: some View {
        let isCurrent = explorer.depth == level
        let board = explorer.boards.indices.contains(level) ? explorer.boards[level] : .empty
        let lines = board.lines
        let away = explorer.away(from: level)

        ScrollViewReader { scroller in
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(lines) { line in
                        if level == 0 {
                            LineGroup(line: line, axis: board.axis, explorer: explorer, isShown: isCurrent, away: away)
                                .transition(.asymmetric(insertion: .opacity, removal: .opacity.animation(Theme.fast)))
                        } else {
                            LineRow(
                                line: line, axis: board.axis, scope: scope, isSelected: isCurrent && explorer.selection[level] == line.id,
                                isLifted: away.contains(line.id), isShown: isCurrent,
                                point: { explorer.point(at: line.id, isInside: $0, level: level) }, open: { explorer.open(line, at: level) }
                            )
                            .onGeometryChange(for: CGFloat.self) { $0.frame(in: .named("window")).minY } action: {
                                explorer.rowTops["\(level)|\(line.id)"] = $0
                            }
                            .transition(.asymmetric(insertion: .opacity, removal: .opacity.animation(Theme.fast)))
                        }
                    }
                }
                .contentShape(.rect)
                .overlay { CutLayer(cutter: cutter) }
                .highPriorityGesture(cutting)
                .highlighted()
                .environment(cutter)
                .pageMargins(width: width)
                .padding(.top, Theme.near)
                .padding(.bottom, ExplorerView.footerHeight)
            }
            .scrollIndicators(.automatic)
            .softEdges()
            .onChange(of: explorer.selection[level]) { _, id in
                guard let id else { return }
                // A row that was never on screen is only known by its app.
                if let group = lines.first(where: { $0.rows.contains { $0.id == id } }) { scroller.scrollTo(group.id) }
                scroller.scrollTo(id)
            }
        }
        .overlay {
            // Once the last row has faded.
            if lines.isEmpty, isCurrent, !explorer.isLoading {
                EmptyWords(explorer: explorer, level: level)
                    .transition(.appear(Theme.enterAfter))
            }
        }
        .padding(.top, ExplorerView.listTop)
        .onChange(of: board.rows) { _, rows in cutter.settle(rows) }
        .onAppear { cutter.change = change }
        .onChange(of: isHeld) { _, isHeld in
            // A drag that the system takes away never ends. Nothing is cut then.
            guard !isHeld, cutter.isCutting else { return }
            explorer.isCutting = false
            _ = cutter.end()
            cutter.mend()
        }
        .animation(Theme.enter, value: board.rows.map(\.id))
        .opacity(isCurrent ? 1 : 0)
        .animation(isCurrent ? Theme.enterAfter : Theme.fast, value: isCurrent)
        .allowsHitTesting(isCurrent)
        .accessibilityHidden(!isCurrent)
    }
}

private struct EmptyWords: View {
    let explorer: Explorer
    let level: Int

    var body: some View {
        Text(words)
            .font(Theme.body)
            .foregroundStyle(Theme.muted)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .padding(.horizontal, Theme.margin)
            .padding(.top, Theme.apart)
    }

    private var words: String {
        let span = explorer.spanWords
        if level > 0 { return "Nothing here \(span)." }
        if explorer.isSearching { return "Nothing \(span) matches “\(explorer.search)”." }
        return switch explorer.filter {
        case .all: "Nothing has gone online \(span)."
        // The rest is older than the span the reader chose.
        case .flagged: explorer.boards[0].flagged > 0 ? "Nothing to look at \(span)." : "Nothing left to look at."
        case .new: "Nothing new \(span)."
        }
    }
}

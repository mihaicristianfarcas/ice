import IceKit
import SwiftUI

/// Inside an app, a site or macOS itself. The line that was clicked becomes the heading.
struct ScopePage: View {
    let store: IceStore
    let page: Explorer.Page
    let scope: LineBoard.Scope
    let index: Int
    let width: CGFloat
    /// Another line was opened while this one was on its way home. Only the line is left, and it fades with its list.
    let kept: Explorer.Drawn.Kept?

    private var explorer: Explorer { store.explorer }

    var body: some View {
        let origin = page.origin
        let isOpen = kept == nil && explorer.depth > index
        let isCovered = explorer.depth > (kept == nil ? index + 1 : index)
        let travels = page.line != nil && !explorer.reducesMotion
        let isHighlighted = travels && !isOpen && explorer.selection[index] == page.line?.id
        let board = kept?.board ?? (explorer.boards.indices.contains(index + 1) ? explorer.boards[index + 1] : .empty)
        let whole = board.whole
        // In the list of apps it began in a point beside the name, with a curve that straightens on the way.
        let hasEnds = travels && origin == .everything, lift = travels && !isOpen ? page.nameOffset : 0
        let color = page.line.map { $0.color(isLit: isHighlighted) } ?? Theme.faint

        ZStack(alignment: .topLeading) {
            if kept != nil {
                EmptyView()
            } else if case .pair = scope {
                PastWords(line: explorer.boards.indices.contains(index + 1) ? explorer.boards[index + 1].lines.first : nil)
                    .offset(x: Theme.margin, y: ExplorerView.listTop + Theme.section)
                    .opacity(isOpen ? 1 : 0)
                    .animation(isOpen ? Theme.enterAfter : Theme.fast, value: isOpen)
                    .accessibilityHidden(!isOpen)
            } else {
                LineList(store: store, level: index + 1, width: width, scope: scope)
            }
            HStack(spacing: Theme.near) {
                ZStack(alignment: .leading) {
                    // Inside an app the row began with an amount, which makes way for the name.
                    if let line = page.line, LineName.isAmount(origin) {
                        LineName(line: line, scope: origin)
                            .animation(isOpen ? Theme.fast : Theme.enterAfter) { $0.opacity(isOpen ? 0 : 1) }
                            .accessibilityHidden(true)
                        name(rowShare: 0).animation(isOpen ? Theme.enterAfter : Theme.fast) { $0.opacity(isOpen ? 1 : 0) }
                    } else {
                        name(rowShare: travels && !isOpen ? 1 : 0)
                    }
                }
                .frame(width: LineGeometry.nameWidth(in: origin), height: Theme.heading, alignment: .leading)
                .background { if page.group != nil { Theme.page.padding(.leading, -Theme.near) } }
                .offset(y: lift)
                .opacity(explorer.hasName(page) ? 1 : 0)
                .frame(width: LineGeometry.nameWidth, alignment: .leading)
                Trail(bars: whole.bars, axis: board.axis, isShown: !isCovered, line: hasEnds && !isOpen ? color : Theme.faint, hasEnds: hasEnds && !isOpen)
                ZStack(alignment: .trailing) {
                    // These animations hold only the opacity, so both words stay with their line while it travels.
                    if let line = page.line {
                        LineHost(line: line, scope: origin)
                            .animation(isOpen ? Theme.fast : Theme.enterAfter) { $0.opacity(isOpen ? 0 : 1) }
                            .accessibilityHidden(true)
                    }
                    Text(count(whole))
                        .font(Theme.body)
                        .monospacedDigit()
                        .foregroundStyle(Theme.muted)
                        .animation(isOpen ? Theme.enterAfter : Theme.fast) { $0.opacity(isOpen ? 1 : 0) }
                }
                .frame(width: LineGeometry.hostWidth, alignment: .trailing)
            }
            .frame(width: width, height: LineGeometry.rowHeight)
            .background(alignment: .leading) {
                if hasEnds {
                    Strand(from: LineGeometry.rowHeight / 2 + lift, to: LineGeometry.rowHeight / 2)
                        .stroke(color, lineWidth: LineGeometry.hairline)
                        .frame(width: LineGeometry.fan.upperBound - LineGeometry.fan.lowerBound)
                        .overlay(alignment: .leading) { LineEnd().offset(x: -LineGeometry.end / 2, y: lift) }
                        .offset(x: LineGeometry.fan.lowerBound)
                        .opacity(isOpen ? 0 : 1)
                }
            }
            .background {
                TravellingGround(highlight: isHighlighted ? 1 : 0, inset: page.group != nil ? LineGeometry.fan.upperBound + Theme.near : 0)
                    .padding(.horizontal, -Theme.near)
            }
            .allowsHitTesting(false)
            .overlay {
                if kept == nil, !isOpen { TurnAround { explorer.arrive(page) }.padding(.horizontal, -Theme.near) }
            }
            .modifier(Travelling(y: travels && !isOpen ? page.top : ExplorerView.headTop - (LineGeometry.rowHeight - Theme.heading) / 2))
            .offset(x: Theme.margin)
            .opacity(isCovered ? 0 : travels || isOpen ? 1 : 0)
            // Without the travelling line, one screen leaves before the other arrives.
            .transaction(value: isOpen) { if !travels { $0.animation = isOpen ? Theme.enterAfter : Theme.fast } }
            .animation(kept == nil || isCovered ? Theme.fast : Theme.enterAfter, value: isCovered)
            .accessibilityHidden(isCovered || kept != nil)
        }
    }

    private func name(rowShare: Double) -> some View {
        TravellingName(title: page.title, flag: page.origin == .everything ? (page.group ?? page.line)?.flag : nil, rowShare: rowShare) {
            if let line = page.line {
                AppMark(app: line.app)
            } else if let path = page.iconPath {
                AppMark(app: AppParty(id: path, name: page.title, path: path, isSystem: false))
            } else {
                SymbolMark(name: "globe")
            }
        }
        .accessibilityAddTraits(.isHeader)
    }

    private func count(_ whole: LineBoard.Whole) -> String {
        let bytes = PlainWords.bytes(whole.bytes)
        return switch scope {
        case .site: "\(PlainWords.count(whole.apps, "app")), \(bytes)"
        case .system: "\(PlainWords.count(whole.apps, "service")), \(bytes)"
        case .pair(_, SiteParty.lookups.id): PlainWords.count(whole.connections, "lookup")
        case .pair: "\(PlainWords.count(whole.connections, "connection")), \(bytes)"
        case .app, .everything: "\(PlainWords.count(whole.sites, "site")), \(bytes)"
        }
    }
}

/// The end of the way back in time: how often and when, but no connection to open any more.
private struct PastWords: View {
    let line: LineBoard.Line?

    var body: some View {
        if let line {
            VStack(alignment: .leading, spacing: Theme.apart) {
                PanelTitle(text: line.pastSentence())
                Text("Ice keeps single connections for about a day. Of anything older it only has totals by the hour.")
                    .font(Theme.body)
                    .foregroundStyle(Theme.muted)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: Theme.measure, alignment: .leading)
            }
        }
    }
}

import IceKit
import SwiftUI

/// One line in a list: who, what moved and when, where to.
struct LineRow: View {
    let line: LineBoard.Line
    let axis: BarAxis
    let scope: LineBoard.Scope
    let isSelected: Bool
    /// Its page is open, so the line is drawn there instead.
    let isLifted: Bool
    /// Its list isn't under another page.
    let isShown: Bool
    var start = Start.name
    /// The pointer or the arrow keys are on it.
    var isLit = false
    /// The pointer came to it or left it.
    let point: (Bool) -> Void
    /// How much higher or lower the point beside the app is, where the line comes from.
    var lift: CGFloat?
    let open: () -> Void
    @Environment(Cutter.self) private var cutter: Cutter?

    private var isCut: Bool { line.isCut || cutter?.pending.contains(line.id) == true }

    /// What is before the line: its name, the room for a name that `LineGroup` draws, or nothing, where it is one of several.
    enum Start { case name, bare, branch }

    var body: some View {
        Button(action: open) {
            HStack(spacing: Theme.near) {
                if start != .branch {
                    ZStack { if start == .name { LineName(line: line, scope: scope) } }
                        .frame(width: LineGeometry.nameWidth, alignment: .leading)
                }
                Trail(bars: line.bars, axis: axis, isShown: isShown, line: scope == .everything ? line.color(isLit: isLit) : Theme.faint, hasEnds: scope == .everything,
                      isCut: isCut, isLent: cutter?.drawn.contains(line.id) == true)
                    .onGeometryChange(for: Cutter.Place.self) { [lift] in Cutter.Place(trail: $0.frame(in: .named(Highlight.space)), lift: lift) } action: {
                        cutter?.place(line, axis: axis, at: $0)
                    }
                    .onChange(of: line) { cutter?.renew(line, axis: axis) }
                LineHost(line: line, scope: scope, isCut: isCut)
                    .frame(width: LineGeometry.hostWidth, alignment: .trailing)
            }
            .frame(height: LineGeometry.rowHeight)
            .opacity(isLifted ? 0 : 1)
        }
        .buttonStyle(RowButtonStyle(isSelected: isSelected, isEmpty: isLifted, point: point))
        .padding(.leading, start == .branch ? LineGeometry.fan.upperBound + Theme.near : 0)
        .contextMenu { if let cutter, canChange { Button(isCut ? "Allow again" : "Block") { cutter.change(line) } } }
        .onDisappear { cutter?.forget(line.id) }
        .accessibilityElement(children: .ignore)
        .accessibilityAddTraits(isSelected ? [.isButton, .isSelected] : .isButton)
        .accessibilityLabel(spoken)
        .accessibilityAction(.default, open)
        .accessibilityActions { if let cutter, canChange { Button(isCut ? "Allow again" : "Block") { cutter.change(line) } } }
    }

    /// Lines that stand for several places open, and there each of them has its own.
    private var canChange: Bool { line.others == 0 && !line.isRest && line.id != AppParty.macOS.id && line.site != .lookups }

    private var spoken: String {
        var parts = [line.app.name, line.site == .lookups ? line.place : "to \(line.host)"]
        if line.others > 0 { parts.append(LineHost.more(line, scope: scope)) }
        parts.append(PlainWords.bytes(line.bytes))
        if let flag = line.flag { parts.append(PlainWords.reason(flag.kind)) }
        if isCut { parts.append("blocked") } else if line.isBlocked { parts.append("some blocked") }
        return parts.joined(separator: ", ")
    }
}

/// The app on its way between its row and the top of its page. In the list it stands higher when there is a reason to look
/// under it, and leaves that behind.
struct TravellingName<Mark: View>: View {
    let title: String
    let flag: AnomalyFlag?
    /// From 1 in the list to 0 on the page.
    let rowShare: Double
    var isHovered = false
    @ViewBuilder let mark: Mark

    var body: some View {
        HStack(spacing: Theme.near) {
            mark
            ZStack(alignment: .leading) {
                Text(title)
                    .font(Theme.name)
                    .foregroundStyle(isHovered ? Theme.accent : Theme.text)
                    .truncationMode(.middle)
                    .offset(y: flag == nil ? 0 : -LineGeometry.nameRise * rowShare)
                if let flag {
                    Text(PlainWords.reason(flag.kind))
                        .font(Theme.small)
                        .foregroundStyle(flag.severity == .critical ? Theme.danger : Theme.attention)
                        .offset(y: LineGeometry.detailDrop)
                        .opacity(rowShare)
                        .accessibilityHidden(true)
                }
            }
            .lineLimit(1)
        }
    }
}

struct LineName: View {
    let line: LineBoard.Line
    let scope: LineBoard.Scope
    var isHovered = false

    /// Inside an app every line starts there, so the start says how much instead of who, once more.
    static func isAmount(_ scope: LineBoard.Scope) -> Bool { if case .app = scope { true } else { false } }

    var body: some View {
        let isAmount = Self.isAmount(scope)
        HStack(spacing: Theme.near) {
            AppMark(app: line.app).opacity(isAmount ? 0 : 1)
            WithDetail(alignment: .leading, detail: line.flag.map { PlainWords.reason($0.kind) }) {
                Text(isAmount ? PlainWords.bytes(line.bytes) : line.app.name)
                    .font(isAmount ? Theme.body : Theme.name)
                    .monospacedDigit()
                    .foregroundStyle(isHovered ? Theme.accent : isAmount ? Theme.muted : Theme.text)
            } words: {
                Text($0).foregroundStyle(line.flag?.severity == .critical ? Theme.danger : Theme.attention)
            }
        }
    }
}

/// A name in the middle of its row. It moves up when there is a detail to put under it.
private struct WithDetail<Kind: Hashable, Name: View, Words: View>: View {
    let alignment: Alignment
    /// Another kind of detail replaces the one that was there. The same one can still count on.
    let detail: Kind?
    @ViewBuilder let name: Name
    @ViewBuilder let words: (Kind) -> Words

    var body: some View {
        ZStack(alignment: alignment) {
            name.offset(y: detail == nil ? 0 : -LineGeometry.nameRise)
            if let detail {
                words(detail)
                    .font(Theme.small)
                    .offset(y: LineGeometry.detailDrop)
                    .id(detail)
                    .transition(.appear)
            }
        }
        .lineLimit(1)
        .settles(on: detail)
    }
}

struct LineHost: View {
    let line: LineBoard.Line
    let scope: LineBoard.Scope
    var isCut = false

    var body: some View {
        let isAmount = Self.isAmount(line, scope: scope)
        WithDetail(alignment: .trailing, detail: detail) {
            Text(isAmount ? PlainWords.bytes(line.bytes) : line.place)
                .font(Theme.body)
                .monospacedDigit()
                .foregroundStyle(isAmount || line.isRest || isCut || line.isCut ? Theme.muted : Theme.text)
                .truncationMode(.middle)
        } words: {
            switch $0 {
            case .blocked: Text("Blocked").foregroundStyle(Theme.danger)
            case .someBlocked: Text("Some blocked").foregroundStyle(Theme.danger)
            case .more: Text(Self.more(line, scope: scope)).foregroundStyle(Theme.muted).rolls(line.others)
            }
        }
    }

    private enum Detail { case blocked, someBlocked, more }

    private var detail: Detail? {
        if isCut || line.isCut { return .blocked }
        if line.isBlocked { return line.blocked < line.connections ? .someBlocked : .blocked }
        return line.others > 0 ? .more : nil
    }

    /// Inside a site the end is the same everywhere, so it says how much, unless it is a part of the site with its own name.
    static func isAmount(_ line: LineBoard.Line, scope: LineBoard.Scope) -> Bool {
        if case .site = scope { line.host == line.site.name || line.others > 0 } else { false }
    }

    static func more(_ line: LineBoard.Line, scope: LineBoard.Scope) -> String {
        line.id == AppParty.macOS.id
            ? PlainWords.count(line.others, "service")
            : "and \(line.others) more"
    }
}

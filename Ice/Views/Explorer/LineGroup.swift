import IceKit
import SwiftUI

/// One app and everywhere it goes. Its lines leave from one point beside its name, and each ends in a point at its site.
/// A line that is opened takes its curve and the name along.
struct LineGroup: View {
    let line: LineBoard.Line
    let axis: BarAxis
    let explorer: Explorer
    let isShown: Bool
    /// The lines that are drawn by a page right now.
    let away: Set<String>
    @Environment(Cutter.self) private var cutter: Cutter?

    var body: some View {
        let rows = line.rows, isFan = rows.count > 1
        let origin = CGFloat(rows.count) * LineGeometry.rowHeight / 2
        let selected = isShown ? explorer.selection[0] : nil, pointed = isShown ? explorer.pointed : nil
        let isAway = rows.contains { away.contains($0.id) }

        ZStack(alignment: .topLeading) {
            VStack(spacing: 0) {
                ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                    LineRow(
                        line: row, axis: axis, scope: .everything, isSelected: selected == row.id, isLifted: away.contains(row.id),
                        isShown: isShown, start: isFan ? .branch : .bare,
                        isLit: row.id == selected || row.id == pointed, point: { explorer.point(at: row.id, isInside: $0, level: 0) },
                        lift: origin - (CGFloat(index) + 0.5) * LineGeometry.rowHeight, open: { explorer.open(row, at: 0) }
                    )
                    .onGeometryChange(for: CGFloat.self) { $0.frame(in: .named("window")).minY } action: { explorer.rowTops["0|\(row.id)"] = $0 }
                    .transition(.asymmetric(insertion: .opacity, removal: .opacity.animation(Theme.fast)))
                }
            }
            ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                let isLit = row.id == selected || row.id == pointed, isCut = row.isCut || cutter?.pending.contains(row.id) == true
                Strand(from: origin, to: (CGFloat(index) + 0.5) * LineGeometry.rowHeight)
                    .trim(from: 0, to: isCut ? 0 : 1)
                    .stroke(row.color(isLit: isLit), lineWidth: LineGeometry.hairline)
                    .animation(Theme.fast, value: isLit)
                    .frame(width: LineGeometry.fan.upperBound - LineGeometry.fan.lowerBound)
                    .offset(x: LineGeometry.fan.lowerBound)
                    .animation(isCut ? nil : Theme.fast, value: isCut)
                    .opacity(away.contains(row.id) || cutter?.drawn.contains(row.id) == true ? 0 : 1)
                    .zIndex(isLit ? 2 : row.flag != nil ? 1 : 0)
                    .transition(.appear)
            }
            .allowsHitTesting(false)
            .accessibilityHidden(true)
            LineEnd()
                .offset(x: LineGeometry.fan.lowerBound - LineGeometry.end / 2, y: origin - LineGeometry.end / 2)
                .opacity(!isFan && isAway ? 0 : 1)
                .zIndex(3)
                .allowsHitTesting(false)
                .accessibilityHidden(true)
            name(rows: rows, isFan: isFan)
                .opacity(isAway ? 0 : 1)
                .frame(width: LineGeometry.branchName, height: LineGeometry.rowHeight, alignment: .leading)
                .offset(y: origin - LineGeometry.rowHeight / 2)
                .zIndex(3)
        }
        .padding(.vertical, isFan ? Theme.near : 0)
        .settles(on: rows.map(\.id))
        .accessibilityElement(children: .contain)
    }

    /// With several sites it leads to the page of the app. With one, the row has the click.
    private func name(rows: [LineBoard.Line], isFan: Bool) -> some View {
        DoorButton(help: "Everywhere \(line.app.name) goes", isEnabled: isFan, action: { explorer.openApp(of: line) }) { isHovered in
            LineName(line: isFan ? line : rows[0], scope: .everything, isHovered: isHovered)
        }
        .accessibilityHidden(!isFan)
        .accessibilitySortPriority(1)
    }
}

extension LineBoard.Line {
    /// The line itself, from the app to the site. One that is worth a look can be followed from end to end.
    func color(isLit: Bool) -> Color {
        if let flag { return flag.severity == .critical ? Theme.danger : Theme.attention }
        return isLit ? Theme.text : Theme.faint
    }
}

/// From the point beside an app to the line of one of its sites.
struct Strand: Shape {
    var from: CGFloat
    var to: CGFloat

    nonisolated var animatableData: AnimatablePair<CGFloat, CGFloat> {
        get { AnimatablePair(from, to) }
        set { (from, to) = (newValue.first, newValue.second) }
    }

    nonisolated func path(in rect: CGRect) -> Path {
        Path { path in
            path.move(to: CGPoint(x: rect.minX, y: from))
            path.addCurve(to: CGPoint(x: rect.maxX, y: to), control1: CGPoint(x: rect.midX, y: from), control2: CGPoint(x: rect.midX, y: to))
        }
    }
}

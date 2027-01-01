import IceKit
import SwiftUI

/// The same line that was clicked, on its way to being the whole story of one connection.
///
/// `openness` runs from 0, where this matches the row it grew out of, to 1, where the ends sit above the line and
/// the stops stand along it. Everything is a function of that one number, so the motion can turn around anywhere.
struct OpenLine: View, Animatable {
    var openness: CGFloat
    var top: CGFloat
    let width: CGFloat
    /// The list it came from has it highlighted.
    let isSelected: Bool
    let page: Explorer.Page
    /// Another line of its app has the name.
    let hasName: Bool
    let trace: Explorer.Trace
    let stop: FlowStory.StopKind?
    let isOpen: Bool
    let pick: (FlowStory.StopKind) -> Void
    let openApp: () -> Void
    let openSite: () -> Void
    /// Only while it is on its way back.
    let turnAround: (() -> Void)?

    nonisolated var animatableData: AnimatablePair<CGFloat, CGFloat> {
        get { AnimatablePair(openness, top) }
        set { (openness, top) = (newValue.first, newValue.second) }
    }

    private var line: LineBoard.Line? { page.line }
    private var scope: LineBoard.Scope { page.origin }

    var body: some View {
        let story = trace.story
        let places = LineGeometry.stops(story.stops, width: width)
        let lineY = LineGeometry.mix(LineGeometry.rowHeight / 2, LineGeometry.traceLine, openness)
        let nameY = LineGeometry.mix(LineGeometry.rowHeight / 2 + page.nameOffset, Theme.heading / 2, openness)
        let hostY = LineGeometry.mix(LineGeometry.rowHeight / 2, Theme.heading / 2, openness)
        let height = LineGeometry.mix(LineGeometry.rowHeight, LineGeometry.traceHeight, openness)
        let rowShare = 1 - LineGeometry.ramp(openness, 0, 0.4)
        let ownShare = LineGeometry.ramp(openness, 0.4, 0.8)

        let isSameHost = line.map { $0.place == story.host && $0.others == 0 && !$0.isBlocked && !LineHost.isAmount($0, scope: scope) } ?? false

        let isBranch = page.group != nil, flag = (page.group ?? line)?.flag

        ZStack(alignment: .topLeading) {
            TravellingGround(highlight: isSelected ? rowShare : 0, inset: isBranch ? LineGeometry.fan.upperBound + Theme.near : 0)
                .frame(width: width + 2 * Theme.near, height: height)
                .offset(x: -Theme.near)
            if isBranch, hasName {
                // The name leaves from beside its lines, and passes other names on its way.
                Theme.page
                    .frame(width: LineGeometry.branchName + Theme.near, height: Theme.heading)
                    .offset(x: -Theme.near, y: nameY - Theme.heading / 2)
            }
            path(lineY: lineY, rowShare: rowShare)
            Canvas { context, size in draw(context, places: places, lineY: lineY) }
                .frame(width: width, height: LineGeometry.traceHeight)
                .accessibilityHidden(true)

            let isAmount = line != nil && LineName.isAmount(scope)
            if isAmount, let line {
                LineName(line: line, scope: scope)
                    .frame(width: LineGeometry.nameWidth, height: Theme.heading, alignment: .leading)
                    .offset(y: nameY - Theme.heading / 2)
                    .opacity(rowShare)
                    .accessibilityHidden(true)
            }
            DoorButton(help: "Everywhere \(story.app.name) goes", isEnabled: isOpen, action: openApp) { isHovered in
                TravellingName(title: story.app.name, flag: flag, rowShare: rowShare, isHovered: isHovered) { AppMark(app: story.app) }
            }
            .frame(width: LineGeometry.mix(LineGeometry.nameWidth(in: scope), width / 2 - Theme.near, openness), height: Theme.heading, alignment: .leading)
            .offset(y: nameY - Theme.heading / 2)
            .opacity(!hasName ? 0 : isAmount ? ownShare : 1)

            if let line {
                LineHost(line: line, scope: scope)
                    .frame(width: LineGeometry.hostWidth, height: Theme.heading, alignment: .trailing)
                    .offset(x: width - LineGeometry.hostWidth, y: hostY - Theme.heading / 2)
                    .opacity(isSameHost ? 0 : rowShare)
                    .accessibilityHidden(true)
            }
            DoorButton(help: "Everything that goes to \(story.site.name)", isEnabled: isOpen, action: openSite) { isHovered in
                Text(story.host)
                    .font(Theme.body)
                    .foregroundStyle(isHovered ? Theme.accent : Theme.text)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .frame(width: LineGeometry.mix(LineGeometry.hostWidth, width / 2 - Theme.near, openness), height: Theme.heading, alignment: .trailing)
            .offset(x: width - LineGeometry.mix(LineGeometry.hostWidth, width / 2 - Theme.near, openness), y: hostY - Theme.heading / 2)
            .opacity(isSameHost ? 1 : ownShare)

            if let talk = places.talk {
                // Drawn by the canvas while it opens, and from then on by the system, because it changes every second.
                MovingBars(bars: trace.bars, axis: trace.axis, reach: LineGeometry.traceReach, color: stop == .talked ? Theme.accent : Theme.text)
                    .frame(width: max(0, talk.upperBound - talk.lowerBound - 2 * Theme.apart), height: Self.talkHeight)
                    .offset(x: talk.lowerBound + Theme.apart, y: lineY - Self.talkHeight / 2)
                    .opacity(openness == 1 ? 1 : 0)
                    .id(trace.flow.id)
                    .accessibilityHidden(true)
            }
            // A new stop fades in, and the others make room for it.
            ZStack(alignment: .topLeading) {
                ForEach(Array(story.stops.enumerated()), id: \.element.id) { index, item in
                    if item.kind != .talked, let x = places.x[item.kind] {
                        mark(item, x: x, share: share(index), lineY: lineY).transition(.appear)
                    }
                }
                ChosenMark(stop: stop == .talked ? nil : stop, x: stop.flatMap { places.x[$0] } ?? 0, y: lineY, width: width)
                    .opacity(openness)
                ForEach(Array(story.stops.enumerated()), id: \.element.id) { index, item in
                    stopButton(item, index: index, count: story.stops.count, places: places, lineY: lineY).transition(.appear)
                }
            }
            .settles(on: story.stops.map(\.id))
        }
        .frame(width: width, height: LineGeometry.traceHeight, alignment: .topLeading)
        .allowsHitTesting(isOpen)
        .overlay(alignment: .topLeading) {
            // No taller than the line looks, or it would take the clicks of the row below while it lands.
            if let turnAround { TurnAround(action: turnAround).frame(width: width + 2 * Theme.near, height: height).offset(x: -Theme.near) }
        }
        .offset(y: top)
    }

    private static let talkHeight = 2 * (Waveform.gap + LineGeometry.traceReach)

    /// Stops arrive from left to right, the way the connection did.
    private func share(_ index: Int) -> CGFloat {
        let start = 0.35 + CGFloat(index) * 0.06
        return LineGeometry.ramp(openness, start, start + 0.3)
    }

    /// The line itself. In the list of apps it began in a point beside the name, with a curve that straightens on the way.
    private func path(lineY: CGFloat, rowShare: CGFloat) -> some View {
        let row = LineGeometry.rowLine(width: width), hasEnds = scope == .everything
        let start = LineGeometry.mix(LineGeometry.rowStart(in: scope), 0, openness), startY = lineY + page.nameOffset * (1 - openness)
        let end = LineGeometry.mix(row.upperBound + (hasEnds ? LineGeometry.end / 2 : 0), width, openness)
        let bend = LineGeometry.fan.upperBound - LineGeometry.fan.lowerBound
        let thickness = LineGeometry.mix(LineGeometry.hairline, LineGeometry.thickness, openness)
        let path = Path { path in
            path.addPath(Strand(from: startY, to: lineY).path(in: CGRect(x: start, y: 0, width: bend, height: 0)))
            path.addLine(to: CGPoint(x: end, y: lineY))
        }
        return ZStack(alignment: .topLeading) {
            path.stroke(Theme.faint, lineWidth: thickness).opacity(line?.isCut == true ? 1 - rowShare : 1)
            if let line, hasEnds, rowShare > 0 {
                // What it had in the list: its own colour, and a point at both ends.
                Group {
                    path.stroke(line.color(isLit: isSelected), lineWidth: thickness).opacity(line.isCut ? 0 : 1)
                    LineEnd().offset(x: start - LineGeometry.end / 2, y: startY - LineGeometry.end / 2)
                    LineEnd(isCut: line.isCut).offset(x: end - LineGeometry.end / 2, y: lineY - LineGeometry.end / 2)
                }
                .opacity(rowShare)
            }
        }
        .frame(width: width, height: LineGeometry.traceHeight, alignment: .topLeading)
        .accessibilityHidden(true)
    }

    private func draw(_ context: GraphicsContext, places: LineGeometry.Stops, lineY: CGFloat) {
        if let line {
            let row = LineGeometry.rowLine(width: width)
            let rect = CGRect(x: row.lowerBound, y: lineY - 20, width: row.upperBound - row.lowerBound, height: 40)
            Waveform.draw(line.bars, axis: page.axis, in: rect, context: context, color: Theme.text, reach: 17, opacity: 1 - LineGeometry.ramp(openness, 0, 0.35))
        }
        if let talk = places.talk, openness != 1 {
            let grown = LineGeometry.ramp(openness, 0.45, 1)
            let rect = CGRect(
                x: talk.lowerBound + Theme.apart, y: lineY - Self.talkHeight / 2,
                width: talk.upperBound - talk.lowerBound - 2 * Theme.apart, height: Self.talkHeight
            )
            Waveform.draw(trace.bars, axis: trace.axis, in: rect, context: context, color: stop == .talked ? Theme.accent : Theme.text, reach: LineGeometry.traceReach * grown, opacity: grown)
        }
    }

    private func mark(_ item: FlowStory.Stop, x: CGFloat, share: CGFloat, lineY: CGFloat) -> some View {
        StopMark(color: color(of: item), isCurrent: false, x: x, y: lineY, width: width, share: share)
            .opacity(share > 0 ? 1 : 0)
    }

    private func color(of item: FlowStory.Stop) -> Color {
        switch item.tone {
        case .plain: Theme.text
        case .attention: Theme.attention
        case .danger: Theme.danger
        }
    }

    private func stopButton(_ item: FlowStory.Stop, index: Int, count: Int, places: LineGeometry.Stops, lineY: CGFloat) -> some View {
        let x = places.x[item.kind] ?? 0
        let isFirst = index == 0, isLast = index == count - 1
        // Never wider than the room between two stops, so no stop takes its neighbour's click.
        let xs = places.x.values.sorted()
        let gap = zip(xs, xs.dropFirst()).map { $1 - $0 }.min() ?? LineGeometry.stopWidth
        let middle = min(LineGeometry.stopWidth, gap)
        let boxWidth: CGFloat = item.kind == .talked ? (places.talk.map { $0.upperBound - $0.lowerBound - LineGeometry.stopWidth } ?? middle)
            : isFirst || isLast ? min(LineGeometry.stopWidth, gap - middle / 2) : middle
        let left = isFirst ? 0 : isLast ? width - boxWidth : x - boxWidth / 2
        return StopButton(
            item: item, isCurrent: item.kind == stop,
            alignment: isFirst ? .leading : isLast ? .trailing : .center,
            action: { pick(item.kind) }
        )
        .frame(width: max(Theme.section, boxWidth), height: Theme.control + LineGeometry.traceHeight - LineGeometry.traceLine)
        // It begins above the line, so that the mark is a part of it, and ends where its words do.
        .offset(x: left, y: lineY - Theme.control)
        .opacity(share(index))
        .allowsHitTesting(isOpen)
    }
}

/// The mark of the stop that is open. There is one, and it goes along the line to the next.
private struct ChosenMark: View {
    let stop: FlowStory.StopKind?
    let x: CGFloat
    let y: CGFloat
    let width: CGFloat
    /// Where it stands. Without a stop it fades there.
    @State private var place: (stop: FlowStory.StopKind, x: CGFloat)?
    @State private var isOut = false

    var body: some View {
        StopMark(color: Theme.accent, isCurrent: true, x: stop == nil ? place?.x ?? 0 : x, y: y, width: width)
            .animation(isOut && !Theme.reducesMotion ? Theme.follow : nil, value: stop)
            .opacity(stop == nil ? 0 : 1)
            .animation(Theme.fast, value: stop == nil)
            .onChange(of: stop, initial: true) {
                isOut = stop != nil
                if let stop { place = (stop, x) }
            }
            .onChange(of: x) { if let stop { place = (stop, x) } }
    }
}

private struct StopButton: View {
    let item: FlowStory.Stop
    let isCurrent: Bool
    let alignment: HorizontalAlignment
    let action: () -> Void
    @State private var isHovered = false

    var body: some View {
        Button(action: action) {
            VStack(alignment: alignment, spacing: Theme.tight) {
                Text(item.label)
                    .font(Theme.name)
                    .foregroundStyle(isCurrent || isHovered ? Theme.text : tone)
                    .animation(Theme.fast, value: isCurrent || isHovered)
                    .renewed(on: item.label)
                Text(item.time ?? " ")
                    .font(Theme.small)
                    .monospacedDigit()
                    .foregroundStyle(Theme.muted)
            }
            .lineLimit(1)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: Alignment(horizontal: alignment, vertical: .bottom))
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
        .pointerStyle(.link)
        .accessibilityLabel([item.label, item.time, item.headline].compactMap(\.self).joined(separator: ", "))
        .accessibilityAddTraits(isCurrent ? .isSelected : [])
    }

    private var tone: Color {
        switch item.tone {
        case .plain: Theme.muted
        case .attention: Theme.attention
        case .danger: Theme.danger
        }
    }
}

/// A name that leads somewhere.
struct DoorButton<Label: View>: View {
    let help: String
    let isEnabled: Bool
    let action: () -> Void
    @ViewBuilder let label: (Bool) -> Label
    @State private var isHovered = false

    var body: some View {
        Button(action: action) {
            label(isHovered && isEnabled).animation(Theme.fast, value: isHovered && isEnabled).contentShape(.rect)
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
        // Not `disabled`, which would dim the name while it travels.
        .allowsHitTesting(isEnabled)
        .pointerStyle(.link)
        .help(help)
        .accessibilityHint(help)
    }
}

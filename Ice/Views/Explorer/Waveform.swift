import AppKit
import IceKit
import SwiftUI

/// Bytes over time around a line: sent above it, received below.
nonisolated enum Waveform {
    static let gap: CGFloat = 2
    static let sentShade = 0.9, receivedShade = 0.45

    /// Bars of a few seconds each glide on all the time. Once every few seconds all of them at once looked like a stutter.
    /// With longer ones nobody would see it, and they move on when the next one begins.
    @MainActor static func drifts(_ axis: BarAxis) -> Bool { axis.isClock && axis.width <= 60 && !Theme.reducesMotion }

    static func width(step: CGFloat) -> CGFloat { max(1.5, min(4, step - 1.5)) }
    static func height(_ value: Float, reach: CGFloat) -> CGFloat { value > 0 ? max(1.5, CGFloat(value) * reach) : 0 }

    @MainActor static func draw(
        _ bars: [LineBar], axis: BarAxis, in rect: CGRect, context: GraphicsContext, color: Color, reach: CGFloat, opacity: Double = 1
    ) {
        guard !bars.isEmpty, opacity > 0.01 else { return }
        var context = context
        context.clip(to: Path(rect))
        let step = rect.width / CGFloat(bars.count), width = width(step: step), drift = drifts(axis) ? axis.drift(at: .now, over: bars.count) : 0
        var sent = Path(), received = Path()
        for (index, bar) in bars.enumerated() {
            let x = rect.minX + (CGFloat(index) + 0.5 - drift) * step - width / 2
            let up = height(bar.out, reach: reach), down = height(bar.in, reach: reach)
            if up > 0 { sent.addRect(CGRect(x: x, y: rect.midY - gap - up, width: width, height: up)) }
            if down > 0 { received.addRect(CGRect(x: x, y: rect.midY + gap, width: width, height: down)) }
        }
        context.fill(sent, with: .color(color.opacity(sentShade * opacity)))
        context.fill(received, with: .color(color.opacity(receivedShade * opacity)))
    }
}

/// The line of a row: its bytes over time around a hairline.
struct Trail: View {
    let bars: [LineBar]
    let axis: BarAxis
    var reach: CGFloat = 17
    var isShown = true
    var line = Theme.faint
    /// In the list of apps it reaches as far as the point beside the app, and ends in one before the site.
    var hasEnds = false
    /// A rule keeps the app from there. The line is gone, and what moved on it before is still there to see, but pale.
    var isCut = false
    /// `Cutter` draws it, while it is being cut.
    var isLent = false

    var body: some View {
        ZStack {
            Rectangle().fill(line).animation(Theme.fast, value: line).frame(height: LineGeometry.hairline)
                .scaleEffect(x: isCut && !Theme.reducesMotion ? 0 : 1, anchor: .leading)
                // It grows back from the app. When it is cut it is gone at once, because its two ends are what moves.
                .animation(isCut ? nil : Theme.enterAfter, value: isCut)
                .opacity(isCut && Theme.reducesMotion || isLent ? 0 : 1)
                .padding(.leading, hasEnds ? -Theme.near : 0)
                .padding(.trailing, hasEnds ? -LineGeometry.end / 2 : 0)
            MovingBars(bars: bars, axis: axis, reach: reach, isShown: isShown)
                .opacity(isCut ? Theme.disabled : 1)
        }
        .overlay(alignment: .trailing) {
            LineEnd(isCut: isCut).offset(x: LineGeometry.end).opacity(hasEnds ? 1 : 0)
        }
        .animation(Theme.enter, value: isCut)
        .accessibilityHidden(true)
    }
}

/// The point at either end of a line in the list of apps.
struct LineEnd: View {
    /// Nothing leads there any more.
    var isCut = false

    var body: some View { Circle().fill(isCut ? Theme.faint : Theme.text).frame(width: LineGeometry.end, height: LineGeometry.end) }
}

/// The same bars as `Waveform.draw`, for where they change while somebody looks: they grow, and as time moves on, they
/// drift to the left.
///
/// The system works out the frames in between. Ice says at most once a second where the bars are going, which costs the same
/// as drawing them there. Animated by SwiftUI, eight lines took 27% of a core instead of 3%.
struct MovingBars: NSViewRepresentable {
    let bars: [LineBar]
    let axis: BarAxis
    let reach: CGFloat
    var color = Theme.text
    /// A list under an open page keeps up, but nothing is worked out or moved for it until it is back.
    var isShown = true

    func makeNSView(context: Context) -> BarsView { BarsView() }
    func updateNSView(_ view: BarsView, context: Context) { view.show(bars, axis: axis, reach: reach, color: color, isShown: isShown) }

    final class BarsView: NSView {
        private let strip = CALayer(), sent = CAShapeLayer(), received = CAShapeLayer()
        private var bars: [LineBar] = []
        private var axis: BarAxis?
        private var reach: CGFloat = 0
        private var color = Theme.text
        private var drawnSize = CGSize.zero
        private var isBehind = false, isShown = true
        private var changedAt = ContinuousClock.now
        /// What the strip moves for right now. Bars that only grew leave it alone.
        private var course: Course?

        private struct Course: Equatable { let axis: BarAxis, width: CGFloat, count: Int, isShown: Bool }

        override init(frame: NSRect) {
            super.init(frame: frame)
            wantsLayer = true
            clipsToBounds = true
            layer?.addSublayer(strip)
            for part in [sent, received] { strip.addSublayer(part) }
            setAccessibilityElement(false)
        }

        @available(*, unavailable) required init?(coder: NSCoder) { nil }

        /// The row under it is what gets clicked.
        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        override func viewDidChangeEffectiveAppearance() { atOnce(paint) }

        override func viewDidChangeBackingProperties() {
            super.viewDidChangeBackingProperties()
            atOnce { for part in [sent, received] { part.contentsScale = window?.backingScaleFactor ?? 2 } }
        }

        override func layout() {
            super.layout()
            guard bounds.size != drawnSize else { return }
            drawnSize = bounds.size
            atOnce {
                strip.bounds = CGRect(origin: .zero, size: bounds.size)
                strip.position = CGPoint(x: bounds.midX, y: bounds.midY)
                for part in [sent, received] { part.frame = strip.bounds }
                settle()
            }
        }

        func show(_ next: [LineBar], axis nextAxis: BarAxis, reach: CGFloat, color: Color, isShown: Bool = true) {
            if color != self.color || self.reach != reach {
                let isNew = self.reach == 0
                self.reach = reach
                self.color = color
                atOnce { isNew ? paint() : repaint() }
            }
            let before = bars, move = axis.flatMap(nextAxis.move(since:)), turned = isShown != self.isShown
            self.isShown = isShown
            if next == before, let move, move.isStill(over: next.count), !(isShown && isBehind) {
                if turned { atOnce(drift) }
                return
            }
            (bars, axis) = (next, nextAxis)
            guard drawnSize.width > 0 else { return }
            guard isShown else {
                if turned { atOnce(drift) }
                return isBehind = true
            }
            let passed = min(1, max(Theme.enterSeconds, (.now - changedAt) / .seconds(1)))
            changedAt = .now
            atOnce {
                guard !isBehind, let move, before.count == next.count, !next.isEmpty else { return settle() }
                if Theme.reducesMotion {
                    let fade = CATransition()
                    fade.duration = Theme.enterSeconds
                    layer?.add(fade, forKey: "fade")
                    return settle()
                }
                defer { drift() }
                if Waveform.drifts(nextAxis), abs(move.scale - 1) < 0.0001, abs(move.offset - move.offset.rounded()) < 0.05 {
                    // The layer moves, so here every bar only grows where it is.
                    let gone = Int(move.offset.rounded())
                    let from = paths(next.indices) { place, _ in bar(place + gone, of: before) }, to = paths(next.indices) { place, _ in bar(place, of: next) }
                    return turn(from, into: to)
                }
                // Both ends have a rectangle for the bars that leave and those that come, so one can turn into the other.
                let places = -Int(max(0, move.offset - 0.01).rounded(.up))..<next.count, isSqueezed = abs(move.scale - 1) > 0.0001
                let from = paths(places, middle: { move.before(Double($0) + 0.5) }) { place, middle in
                    // Squeezed bars don't stand for quite the same moments as before. What was over by then has only moved.
                    let isPast = isSqueezed && move.before(Double(place + 1)) <= Double(before.count - 1)
                    return isPast ? bar(place, of: next) : bar(Int(middle.rounded(.down)), of: before)
                }
                let to = paths(places) { place, _ in bar(place, of: next) }
                // A connection that goes on is squeezed a little every second. It takes that second for it, and never stands still.
                turn(from, into: to, steadily: isSqueezed ? passed : nil)
            }
        }

        private func turn(_ from: (sent: CGPath, received: CGPath), into to: (sent: CGPath, received: CGPath), steadily seconds: Double? = nil) {
            for (part, from, to) in [(sent, from.sent, to.sent), (received, from.received, to.received)] {
                part.path = to
                guard from != to else { continue }
                let change = change("path", from: from, to: to)
                if let seconds { (change.duration, change.timingFunction) = (seconds, CAMediaTimingFunction(name: .linear)) }
                part.add(change, forKey: "path")
            }
        }

        /// Sets the bars moving with the clock, for as long as it takes until the next one is there. Where they are follows from
        /// the time alone, so it can begin anew at any moment without a jump.
        private func drift() {
            let next = axis.map { Course(axis: $0, width: bounds.width, count: bars.count, isShown: isShown) }
            guard next != course else { return }
            course = next
            strip.removeAnimation(forKey: "drift")
            guard let axis, !bars.isEmpty, Waveform.drifts(axis) else { return strip.setAffineTransform(.identity) }
            let step = bounds.width / CGFloat(bars.count), passed = axis.drift(at: .now, over: bars.count), last = isShown ? 2 : passed
            strip.setAffineTransform(CGAffineTransform(translationX: -last * step, y: 0))
            guard last > passed else { return }
            let glide = CABasicAnimation(keyPath: "transform.translation.x")
            glide.fromValue = -passed * step
            glide.toValue = -last * step
            glide.duration = (last - passed) * axis.width
            glide.timingFunction = CAMediaTimingFunction(name: .linear)
            glide.preferredFrameRateRange = Theme.driftRate
            strip.add(glide, forKey: "drift")
        }

        private func settle() {
            isBehind = false
            for part in [sent, received] { part.removeAnimation(forKey: "path") }
            (sent.path, received.path) = paths(bars.indices) { place, _ in bar(place, of: bars) }
            drift()
        }

        private func bar(_ place: Int, of bars: [LineBar]) -> LineBar { bars.indices.contains(place) ? bars[place] : .empty }

        /// One rectangle for every place. Where there is no bar it is too low to be seen, but it has to be there: two paths
        /// only turn into each other cleanly when they have the same corners, and a flat one has fewer.
        private func paths(
            _ places: Range<Int>, middle: (Int) -> Double = { Double($0) + 0.5 }, bar: (Int, Double) -> LineBar
        ) -> (sent: CGPath, received: CGPath) {
            let sent = CGMutablePath(), received = CGMutablePath()
            let step = bounds.width / CGFloat(max(1, bars.count)), width = Waveform.width(step: step)
            for place in places {
                let middle = middle(place), bar = bar(place, middle)
                let x = CGFloat(middle) * step - width / 2
                let up = max(0.01, Waveform.height(bar.out, reach: reach)), down = max(0.01, Waveform.height(bar.in, reach: reach))
                sent.addRect(CGRect(x: x, y: bounds.midY + Waveform.gap, width: width, height: up))
                received.addRect(CGRect(x: x, y: bounds.midY - Waveform.gap - down, width: width, height: down))
            }
            return (sent, received)
        }

        private func paint() {
            effectiveAppearance.performAsCurrentDrawingAppearance {
                sent.fillColor = NSColor(color.opacity(Waveform.sentShade)).cgColor
                received.fillColor = NSColor(color.opacity(Waveform.receivedShade)).cgColor
            }
        }

        private func repaint() {
            let before = [sent.fillColor, received.fillColor]
            paint()
            for (part, from) in zip([sent, received], before) { part.add(change("fillColor", from: from, to: part.fillColor), forKey: "color") }
        }

        private func change(_ key: String, from: CGPath?, to: CGPath?) -> CABasicAnimation { animation(key, from, to) }
        private func change(_ key: String, from: CGColor?, to: CGColor?) -> CABasicAnimation { animation(key, from, to) }
        private func animation(_ key: String, _ from: Any?, _ to: Any?) -> CABasicAnimation {
            let animation = CABasicAnimation(keyPath: key)
            animation.fromValue = from
            animation.toValue = to
            animation.duration = Theme.enterSeconds
            animation.timingFunction = Theme.enterCurve
            animation.preferredFrameRateRange = Theme.frameRate
            return animation
        }

        /// Layers animate every change by themselves unless they are told not to.
        private func atOnce(_ change: () -> Void) {
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            change()
            CATransaction.commit()
        }
    }
}

/// Where the parts of a line sit. A row and the top of a trace are the same line at two ends of one motion.
nonisolated enum LineGeometry {
    /// The line of a row, and the one of an opened connection.
    static let hairline: CGFloat = 1
    static let thickness: CGFloat = 1.5
    static let rowHeight: CGFloat = 44
    /// How high a line of each text is.
    static let titleLine: CGFloat = 27
    static let nameLine: CGFloat = 16
    static let detailLine: CGFloat = 14
    /// A name with a detail under it stands this much higher than one alone, and the detail this much lower.
    static let nameRise = (detailLine + Theme.tight) / 2
    static let detailDrop = (nameLine + Theme.tight) / 2
    static let nameWidth: CGFloat = 252
    /// In the list of apps the name is shorter, just long enough for every reason to look. Between it and the lines, they fan
    /// out from one point.
    static let branchName: CGFloat = 194
    static let fan = (branchName + Theme.near)...nameWidth
    /// The points at both ends of a line in a list.
    static let end: CGFloat = 6
    static let hostWidth: CGFloat = 232
    /// The room a stop's words get, unless its neighbours are closer.
    static let stopWidth: CGFloat = 112
    /// Distance from the top of an opened line to the line itself, how far its bars reach from there, and where the names of
    /// its stops begin: under the longest bar there can be.
    static let traceLine: CGFloat = 72
    static let traceReach: CGFloat = 19
    static let traceLabels = traceLine + Waveform.gap + traceReach + Theme.near
    static let traceHeight = traceLabels + nameLine + Theme.tight + detailLine
    static let talkShare: CGFloat = 0.42

    /// The start of a line in the list of apps, which is the point beside the app's name.
    static func rowStart(in scope: LineBoard.Scope) -> CGFloat { scope == .everything ? fan.lowerBound : nameWidth + Theme.near }

    static func nameWidth(in scope: LineBoard.Scope) -> CGFloat { scope == .everything ? branchName : nameWidth }

    static func rowLine(width: CGFloat) -> ClosedRange<CGFloat> {
        let start = nameWidth + Theme.near, end = width - hostWidth - Theme.near
        return start...max(start, end)
    }

    static func mix(_ from: CGFloat, _ to: CGFloat, _ amount: CGFloat) -> CGFloat { from + (to - from) * amount }

    /// 0 before `start`, 1 after `end`, straight in between.
    static func ramp(_ value: CGFloat, _ start: CGFloat, _ end: CGFloat) -> CGFloat {
        min(1, max(0, (value - start) / (end - start)))
    }

    struct Stops {
        var x: [FlowStory.StopKind: CGFloat] = [:]
        var talk: ClosedRange<CGFloat>?
    }

    /// Stops share the line evenly, except that talking gets the room its waveform needs.
    static func stops(_ stops: [FlowStory.Stop], width: CGFloat) -> Stops {
        var result = Stops()
        let marks = stops.filter { $0.kind != .talked }
        guard marks.count > 1, let last = marks.last else { return result }
        if stops.contains(where: { $0.kind == .talked }) {
            let before = marks.dropLast()
            let edge = width * (1 - talkShare)
            for (index, stop) in before.enumerated() {
                result.x[stop.kind] = before.count == 1 ? 0 : edge * CGFloat(index) / CGFloat(before.count - 1)
            }
            let start = before.count == 1 ? 0 : edge
            result.x[last.kind] = width
            result.talk = start...width
            result.x[.talked] = (start + width) / 2
        } else {
            for (index, stop) in marks.enumerated() { result.x[stop.kind] = width * CGFloat(index) / CGFloat(marks.count - 1) }
        }
        return result
    }
}

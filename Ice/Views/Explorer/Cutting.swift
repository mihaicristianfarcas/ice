import IceKit
import SwiftUI

/// Dragging across the lines of a list. Each one bends under the pointer and snaps, its ends spring back to where they are
/// held, and what was on it falls off. What that means is decided by `Cut`, and a rule is made once the button comes up.
///
/// The ropes are worked out here, in the app, which is dear. So there are only some while lines are being cut, and for half a
/// second after that.
@Observable final class Cutter {
    /// Lines that are drawn here right now, and not by their row.
    private(set) var drawn: Set<String> = []
    /// Cut, and the list hasn't been worked out with the new rule yet.
    private(set) var pending: Set<String> = []
    private(set) var isMoving = false

    /// Where a line is in its list: from the point its app holds, around the curve, to the site.
    nonisolated struct Place: Equatable, Sendable {
        var trail: CGRect
        /// How much higher or lower the point beside the app is. Nil in lists whose lines are straight from their start.
        var lift: CGFloat?
    }
    private struct Row { var line: LineBoard.Line, axis: BarAxis, place: Place, side: CGFloat = 0 }

    @ObservationIgnored private var rows: [String: Row] = [:]
    @ObservationIgnored private var ropes: [Rope] = []
    @ObservationIgnored private var bits: [Bit] = []
    @ObservationIgnored private var blade: [(point: CGPoint, at: Double)] = []
    @ObservationIgnored private var pointer: CGPoint?
    @ObservationIgnored private var now = CACurrentMediaTime()
    @ObservationIgnored private var cuts: [Cut] = []
    @ObservationIgnored private var hasRefused = false

    var isCutting: Bool { pointer != nil }

    /// What the menu of a row, and VoiceOver, do in place of a drag.
    @ObservationIgnored var change: (LineBoard.Line) -> Void = { _ in }

    /// The same without a hand: it snaps in the middle.
    func cut(_ line: LineBoard.Line) {
        pending.insert(line.id)
        guard let row = rows[line.id], !Theme.reducesMotion, !drawn.contains(line.id) else { return }
        begin()
        var rope = Rope(line, axis: row.axis, place: row.place, x: row.place.trail.midX, direction: 1)
        bits = (bits + rope.snap()).suffix(Self.mostBits)
        ropes.append(rope)
        drawn.insert(line.id)
    }

    private static let mostBits = 2_000

    // MARK: Where the lines are

    func place(_ line: LineBoard.Line, axis: BarAxis, at place: Place) { rows[line.id] = Row(line: line, axis: axis, place: place, side: rows[line.id]?.side ?? 0) }
    func renew(_ line: LineBoard.Line, axis: BarAxis) { if let row = rows[line.id] { place(line, axis: axis, at: row.place) } }
    func forget(_ id: String) { rows[id] = nil }

    /// The list knows about these now.
    func settle(_ lines: [LineBoard.Line]) {
        guard !pending.isEmpty else { return }
        pending.subtract(lines.lazy.filter(\.isCut).map(\.id))
    }

    /// Taken back, or no rule came of it.
    func mend() { pending = [] }

    // MARK: The hand

    /// `cut` says what it would mean, or nil where it can't be.
    func move(from start: CGPoint, to point: CGPoint, cut: (LineBoard.Line) -> Cut?) {
        let before = pointer ?? start
        if pointer == nil {
            (cuts, hasRefused) = ([], false)
            for id in rows.keys { rows[id]?.side = 0 }
            begin()
        }
        pointer = point
        blade.append((point, CACurrentMediaTime()))
        // Each line is asked where the hand passed it, so a quick stroke doesn't jump over one.
        for (id, row) in rows where !row.line.isCut && !pending.contains(id) {
            let trail = row.place.trail, y = trail.midY
            let was = row.side == 0 ? sign(before.y - y) : row.side, side = sign(point.y - y)
            // A hand that is right on the line hasn't passed it yet, and still has to be known to come from the side it was on.
            if side != 0 { rows[id]?.side = side }
            let share = point.y == before.y ? 1 : min(1, max(0, (y - before.y) / (point.y - before.y))), x = before.x + (point.x - before.x) * share
            if was != 0, side != 0, was != side, trail.minX...trail.maxX ~= x, !drawn.contains(id), !Theme.reducesMotion {
                ropes.append(Rope(row.line, axis: row.axis, place: row.place, x: x, direction: side))
                drawn.insert(id)
            } else if was != 0, side != 0, was != side, trail.minX...trail.maxX ~= x, Theme.reducesMotion {
                snap(row, cut: cut)
            }
            guard let index = ropes.firstIndex(where: { $0.id == id && $0.push != nil }), let push = ropes[index].push else { continue }
            let depth = push.direction * (point.y - y)
            if depth <= 0 { ropes[index].push = nil }
            guard depth >= Rope.give else { continue }
            if snap(row, cut: cut) { let fallen = ropes[index].snap(); bits = (bits + fallen).suffix(Self.mostBits) } else { ropes[index].push = nil }
        }
    }

    @discardableResult private func snap(_ row: Row, cut: (LineBoard.Line) -> Cut?) -> Bool {
        guard let cut = cut(row.line) else {
            hasRefused = true
            return false
        }
        cuts.append(cut)
        pending.insert(row.line.id)
        return true
    }

    /// The button came up. What was cut, and whether there was a line that can't be.
    func end() -> (cuts: [Cut], hasRefused: Bool) {
        pointer = nil
        for index in ropes.indices { ropes[index].push = nil }
        defer { cuts = [] }
        return (cuts, hasRefused)
    }

    private func sign(_ value: CGFloat) -> CGFloat { value > 0 ? 1 : value < 0 ? -1 : 0 }

    // MARK: Motion

    private func begin() {
        guard !isMoving else { return }
        now = CACurrentMediaTime()
        isMoving = true
    }

    /// Called for each frame while something moves.
    func advance() {
        let time = CACurrentMediaTime(), steps = min(24, Int((time - now) * 480))
        guard steps > 0 else { return }
        now = steps == 24 ? time : now + Double(steps) / 480
        for index in ropes.indices { for _ in 0..<steps { ropes[index].step(1 / 480, pointer: pointer) } }
        for index in bits.indices { bits[index].step(Double(steps) / 480) }
        bits.removeAll { $0.age >= $0.life }
        blade.removeAll { time - $0.at > Self.bladeLength }
        ropes.removeAll(where: \.isDone)
        let still = Set(ropes.map(\.id))
        if drawn != still { drawn = still }
        if ropes.isEmpty, bits.isEmpty, blade.isEmpty, pointer == nil { isMoving = false }
    }

    private static let bladeLength = 0.13

    func draw(in context: GraphicsContext) {
        for rope in ropes { rope.draw(in: context) }
        for bit in bits { bit.draw(in: context) }
        let time = CACurrentMediaTime()
        for (from, to) in zip(blade, blade.dropFirst()) {
            let share = max(0, 1 - (time - to.at) / Self.bladeLength)
            var path = Path()
            path.move(to: from.point)
            path.addLine(to: to.point)
            context.stroke(path, with: .color(Theme.text.opacity(share)), style: StrokeStyle(lineWidth: 3 * share, lineCap: .round))
        }
    }
}

/// One line while it is being cut: a string that gives, and after that two ends that are pulled in.
private struct Rope: Identifiable {
    /// How far it can be pushed before it snaps.
    static let give: CGFloat = 12
    private static let count = 56, life = 0.45

    struct Piece {
        var points: [CGPoint], speeds: [CGVector]
        let isHeldAtStart: Bool
        var age = 0.0
    }

    let id: String
    let line: LineBoard.Line
    private let axis: BarAxis
    private let trail: CGRect
    private let rest: [CGPoint]
    private let link: CGFloat
    private var points: [CGPoint]
    private var speeds: [CGVector]
    private var pieces: [Piece]?
    private var age = 0.0
    private let x: CGFloat
    private let direction: CGFloat
    /// The hand is still on it.
    var push: (x: CGFloat, direction: CGFloat)?

    init(_ line: LineBoard.Line, axis: BarAxis, place: Cutter.Place, x: CGFloat, direction: CGFloat) {
        (id, self.line, self.axis, trail, self.x, self.direction, push) = (line.id, line, axis, place.trail, x, direction, (x, direction))
        // The same curve and the same ends as in the row.
        var path = [CGPoint](), y = trail.midY
        if let lift = place.lift {
            let bend = LineGeometry.fan.upperBound - LineGeometry.fan.lowerBound, start = trail.minX - Theme.near - bend
            for step in 0..<40 {
                let t = CGFloat(step) / 40, m = 1 - t, middle = start + bend / 2
                path.append(CGPoint(
                    x: m * m * m * start + 3 * m * t * middle + t * t * t * (start + bend), y: (y + lift) * (m * m * m + 3 * m * m * t) + y * (3 * m * t * t + t * t * t)
                ))
            }
            path.append(CGPoint(x: start + bend, y: y))
            path.append(CGPoint(x: trail.maxX + LineGeometry.end / 2, y: y))
        } else {
            path = [CGPoint(x: trail.minX, y: y), CGPoint(x: trail.maxX, y: y)]
        }
        y = 0
        let far = path.indices.reduce(into: [CGFloat]()) { all, index in
            all.append(index == 0 ? 0 : all[index - 1] + hypot(path[index].x - path[index - 1].x, path[index].y - path[index - 1].y))
        }
        link = far[far.count - 1] / CGFloat(Self.count - 1)
        var place = 0
        rest = (0..<Self.count).map { index in
            let at = CGFloat(index) * (far[far.count - 1] / CGFloat(Self.count - 1))
            while place < far.count - 2, far[place + 1] < at { place += 1 }
            let share = (at - far[place]) / max(0.001, far[place + 1] - far[place])
            return CGPoint(x: path[place].x + (path[place + 1].x - path[place].x) * share, y: path[place].y + (path[place + 1].y - path[place].y) * share)
        }
        points = rest
        speeds = Array(repeating: .zero, count: Self.count)
    }

    var isDone: Bool {
        if let pieces { return pieces.allSatisfy { $0.age >= Self.life } }
        // One that wasn't cut trembles until it lies still.
        return push == nil && (age > 0.6 || zip(points, rest).allSatisfy { abs($0.y - $1.y) < 0.2 } && speeds.allSatisfy { abs($0.dy) < 6 })
    }

    /// Two ends whip away from the blade. What was on the line is given back, falling.
    mutating func snap() -> [Bit] {
        push = nil
        let at = min(Self.count - 3, max(2, rest.lastIndex { $0.x <= x } ?? 2))
        func piece(_ range: Range<Int>, isHeldAtStart: Bool) -> Piece {
            var piece = Piece(points: Array(points[range]), speeds: Array(speeds[range]), isHeldAtStart: isHeldAtStart)
            for index in piece.points.indices {
                let distance = CGFloat(isHeldAtStart ? piece.points.count - 1 - index : index), weight = exp(-distance * distance / 30)
                piece.speeds[index].dx += (isHeldAtStart ? -230 : 230) * weight
                piece.speeds[index].dy += direction * 280 * weight
            }
            return piece
        }
        pieces = [piece(0..<at + 1, isHeldAtStart: true), piece(at + 1..<Self.count, isHeldAtStart: false)]

        let step = trail.width / CGFloat(max(1, line.bars.count)), drift = Waveform.drifts(axis) ? axis.drift(at: .now, over: line.bars.count) : 0
        return line.bars.enumerated().compactMap { index, bar in
            let place = trail.minX + (CGFloat(index) + 0.5 - drift) * step
            let up = Waveform.height(bar.out, reach: 17), down = Waveform.height(bar.in, reach: 17)
            guard up + down > 0, trail.minX...trail.maxX ~= place else { return nil }
            let near = exp(-pow((place - x) / 80, 2))
            return Bit(
                at: CGPoint(x: place, y: trail.midY), width: Waveform.width(step: step), up: up, down: down,
                speed: CGVector(dx: (place < x ? -1 : 1) * (20 + 90 * near) * .random(in: 0.5...1.5), dy: direction * 70 * near - .random(in: 20...80)),
                spin: .random(in: -4...4), life: .random(in: 0.4...0.55)
            )
        }
    }

    mutating func step(_ time: Double, pointer: CGPoint?) {
        let seconds = CGFloat(time)
        age += time
        guard pieces == nil else {
            for index in pieces!.indices { Self.pull(&pieces![index], link: link, seconds: seconds, within: rest[0].x...rest[Self.count - 1].x) }
            return
        }
        for index in 1..<Self.count - 1 {
            let off = points[index].y - rest[index].y, left = points[index - 1].y - rest[index - 1].y, right = points[index + 1].y - rest[index + 1].y
            speeds[index].dy += ((left + right - 2 * off) * 52_000 - off * 420 - speeds[index].dy * 16) * seconds
        }
        for index in 1..<Self.count - 1 { points[index].y += speeds[index].dy * seconds }
        guard let push, let pointer else { return }
        let depth = min(Self.give, max(0, push.direction * (pointer.y - trail.midY)))
        for index in 1..<Self.count - 1 {
            let weight = exp(-pow((rest[index].x - push.x) / 34, 2))
            guard weight > 0.05 else { continue }
            points[index].y += (rest[index].y + push.direction * depth * weight - points[index].y) * weight
            speeds[index].dy *= 1 - weight
        }
    }

    /// A rope that gets shorter from one end, with its weight. Its links only ever pull, so it curls where there is too much.
    private static func pull(_ piece: inout Piece, link: CGFloat, seconds: CGFloat, within: ClosedRange<CGFloat>) {
        piece.age += Double(seconds)
        let share = min(1, CGFloat(piece.age / life)), length = link * (1 - share * share * (3 - 2 * share) * 0.999)
        let held = piece.isHeldAtStart ? 0 : piece.points.count - 1, before = piece.points, last = piece.points.count - 1
        for index in piece.points.indices where index != held {
            piece.speeds[index].dy += 650 * seconds
            piece.points[index].x += piece.speeds[index].dx * seconds
            piece.points[index].y += piece.speeds[index].dy * seconds
        }
        for _ in 0..<12 {
            for offset in 0..<last {
                let index = piece.isHeldAtStart ? offset : last - 1 - offset
                let dx = piece.points[index + 1].x - piece.points[index].x, dy = piece.points[index + 1].y - piece.points[index].y, distance = hypot(dx, dy)
                guard distance > length, distance > 0.000_001 else { continue }
                let much = (distance - length) / distance, first: CGFloat = index == held ? 0 : index + 1 == held ? 1 : 0.5
                piece.points[index].x += dx * much * first
                piece.points[index].y += dy * much * first
                piece.points[index + 1].x -= dx * much * (1 - first)
                piece.points[index + 1].y -= dy * much * (1 - first)
            }
        }
        let keep = exp(-5 * seconds)
        for index in piece.points.indices {
            // Never over the names.
            piece.points[index].x = min(within.upperBound, max(within.lowerBound, piece.points[index].x))
            piece.speeds[index].dx = min(1_500, max(-1_500, (piece.points[index].x - before[index].x) / seconds)) * keep
            piece.speeds[index].dy = min(1_500, max(-1_500, (piece.points[index].y - before[index].y) / seconds)) * keep
        }
    }

    func draw(in context: GraphicsContext) {
        for points in pieces.map({ $0.filter { $0.age < Self.life }.map(\.points) }) ?? [points] {
            var path = Path()
            path.addLines(points)
            context.stroke(path, with: .color(line.color(isLit: true)), style: StrokeStyle(lineWidth: LineGeometry.hairline, lineCap: .round, lineJoin: .round))
        }
    }
}

/// One bar that lost its line.
private struct Bit {
    var at: CGPoint
    let width: CGFloat, up: CGFloat, down: CGFloat
    var speed: CGVector
    var turn = 0.0
    let spin: Double, life: Double
    var age = 0.0

    init(at: CGPoint, width: CGFloat, up: CGFloat, down: CGFloat, speed: CGVector, spin: Double, life: Double) {
        (self.at, self.width, self.up, self.down, self.speed, self.spin, self.life) = (at, width, up, down, speed, spin, life)
    }

    mutating func step(_ seconds: Double) {
        age += seconds
        speed.dy += 750 * seconds
        at.x += speed.dx * seconds
        at.y += speed.dy * seconds
        turn += spin * seconds
    }

    func draw(in context: GraphicsContext) {
        var context = context
        context.translateBy(x: at.x, y: at.y)
        context.rotate(by: .radians(turn))
        context.opacity = 1 - max(0, age / life - 0.35) / 0.65
        context.fill(Path(CGRect(x: -width / 2, y: -Waveform.gap - up, width: width, height: up)), with: .color(Theme.text.opacity(Waveform.sentShade)))
        context.fill(Path(CGRect(x: -width / 2, y: Waveform.gap, width: width, height: down)), with: .color(Theme.text.opacity(Waveform.receivedShade)))
    }
}

/// Over the rows of a list. It draws nothing, and asks for no frames, until somebody cuts.
struct CutLayer: View {
    let cutter: Cutter

    var body: some View {
        if cutter.isMoving {
            TimelineView(.animation) { time in
                Canvas { context, _ in
                    // Read here, so that each frame draws anew.
                    _ = time.date
                    cutter.draw(in: context)
                }
                .onChange(of: time.date) { cutter.advance() }
            }
            .allowsHitTesting(false)
            .accessibilityHidden(true)
        }
    }
}

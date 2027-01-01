import Foundation

/// When a connection's bytes moved, not just how many.
///
/// The filter reports each connection about once a second. Totals alone lose that rhythm, so this keeps
/// a small, bounded trace of it: up to `maxSamples` samples, merged into wider steps as a connection ages.
public struct FlowActivity: Hashable, Codable, Sendable {
    public struct Sample: Hashable, Codable, Sendable {
        /// Seconds after the connection started.
        public var offset: Double
        public var bytesOut: UInt64
        public var bytesIn: UInt64

        public init(offset: Double, bytesOut: UInt64, bytesIn: UInt64) {
            self.offset = offset
            self.bytesOut = bytesOut
            self.bytesIn = bytesIn
        }

        private enum CodingKeys: String, CodingKey {
            case offset = "t", bytesOut = "o", bytesIn = "i"
        }
    }

    public static let maxSamples = 64

    public private(set) var samples: [Sample] = []
    /// Seconds after the start when the TLS greeting was seen.
    public var securedAt: Double?
    private var step: Double = 0.25

    public init() {}

    public mutating func record(at offset: Double, bytesOut: UInt64, bytesIn: UInt64) {
        guard bytesOut > 0 || bytesIn > 0 else { return }
        let at = max(0, offset)
        if let last = samples.last, bucket(last.offset) >= bucket(at) {
            samples[samples.count - 1].bytesOut &+= bytesOut
            samples[samples.count - 1].bytesIn &+= bytesIn
        } else {
            samples.append(Sample(offset: at, bytesOut: bytesOut, bytesIn: bytesIn))
        }
        while samples.count > Self.maxSamples { widen() }
    }

    private func bucket(_ offset: Double) -> Int { Int(offset / step) }

    private mutating func widen() {
        step *= 2
        var merged: [Sample] = []
        merged.reserveCapacity(Self.maxSamples)
        for sample in samples {
            if let last = merged.last, bucket(last.offset) == bucket(sample.offset) {
                merged[merged.count - 1].bytesOut &+= sample.bytesOut
                merged[merged.count - 1].bytesIn &+= sample.bytesIn
            } else {
                merged.append(sample)
            }
        }
        samples = merged
    }
}

/// One step of a drawn line. Heights run 0 to 1 on a fixed scale, so two lines can be compared by eye.
public struct LineBar: Hashable, Sendable {
    public var out: Float
    public var `in`: Float

    public static let empty = LineBar(out: 0, in: 0)

    public init(out: Float, in inbound: Float) {
        self.out = out
        self.in = inbound
    }

    /// 100 bytes is barely there, 10 MB fills the height.
    public static func height(_ bytes: UInt64) -> Float {
        guard bytes > 0 else { return 0 }
        return Float(min(1, max(0.08, (log10(Double(bytes)) - 1.4) / 5.6)))
    }

    /// One connection from its first moment to its last. Without a recorded rhythm there is one step in the
    /// middle: how much is known, when isn't.
    public static func bars(of flow: NetworkFlow, count: Int, now: Date) -> [LineBar] {
        var buckets = [(out: UInt64, in: UInt64)](repeating: (0, 0), count: max(1, count))
        guard let samples = flow.activity?.samples, !samples.isEmpty else {
            if flow.totalBytes > 0 { buckets[buckets.count / 2] = (flow.bytesOut, flow.bytesIn) }
            return bars(from: buckets)
        }
        let length = axis(of: flow, count: 1, now: now).width
        for sample in samples {
            let index = min(buckets.count - 1, Int(sample.offset / length * Double(buckets.count)))
            buckets[index].out &+= sample.bytesOut
            buckets[index].in &+= sample.bytesIn
        }
        return bars(from: buckets)
    }

    /// The time the bars of a connection stand for. It gets longer until the connection is over.
    public static func axis(of flow: NetworkFlow, count: Int, now: Date) -> BarAxis {
        let end = flow.state == .active ? now : flow.endOrLastActivity
        let length = max(end.timeIntervalSince(flow.startedAt), flow.activity?.samples.last?.offset ?? 0, 0.001)
        return BarAxis(start: flow.startedAt, width: length / Double(max(1, count)))
    }

    /// Bytes per step over a span of time, turned into bars.
    public static func bars(from buckets: [(out: UInt64, in: UInt64)]) -> [LineBar] {
        buckets.map { LineBar(out: height($0.out), in: height($0.in)) }
    }

    /// Several bars drawn as one, as high as the highest of them. They are grouped by the clock and not by their place
    /// in the row, or every group would change its shape whenever time moves on by one bar.
    public static func joined(_ bars: [LineBar], on axis: BarAxis, by count: Int) -> (bars: [LineBar], axis: BarAxis) {
        guard count > 1, bars.count >= count else { return (bars, axis) }
        let first = axis.index, groups = bars.count / count
        // The last one may still fill up. What would be an incomplete one at the start is left out.
        let last = Int((Double(first + bars.count - 1) / Double(count)).rounded(.down)), start = last - groups + 1
        let joined = (start...last).map { group in
            let from = max(0, group * count - first), to = min(bars.count, (group + 1) * count - first)
            return LineBar(out: bars[from..<to].lazy.map(\.out).max() ?? 0, in: bars[from..<to].lazy.map(\.in).max() ?? 0)
        }
        let width = axis.width * Double(count)
        return (joined, BarAxis(start: Date(timeIntervalSinceReferenceDate: Double(start) * width), width: width, isClock: axis.isClock))
    }
}

/// The stretch of time a row of bars covers. It tells time moving on from another question.
public struct BarAxis: Hashable, Sendable {
    public let start: Date
    /// Seconds one bar stands for.
    public let width: Double
    /// The bars begin at whole steps of the clock, and the last one is the one that is filling up now. Time goes by under
    /// them, where others stand for a stretch that is over or that only gets longer.
    public let isClock: Bool

    public init(start: Date, width: Double, isClock: Bool = false) {
        self.start = start
        self.width = width
        self.isClock = isClock
    }

    /// The step of the clock that `date` is in ends here. Bars up to there keep what they stand for until it is over.
    public static func end(of date: Date, step: Double) -> Date {
        Date(timeIntervalSinceReferenceDate: (date.timeIntervalSinceReferenceDate / step).rounded(.up) * step)
    }

    /// How far time has moved on since the last of the bars began, in bars. Whoever draws them that much further to the left
    /// has them glide on without a jump: when the next one begins, every bar is one place further, and this is 0 again.
    /// It goes up to 2, for a next one that comes late.
    public func drift(at date: Date, over count: Int) -> Double {
        let passed = date.timeIntervalSince(start) / width - Double(count - 1)
        return isClock && passed.isFinite ? min(max(passed, 0), 2) : 0
    }

    /// How many bars like these fit between the reference date and the first one.
    fileprivate var index: Int { Int(exactly: (start.timeIntervalSinceReferenceDate / width).rounded()) ?? 0 }

    /// Where bars like these stood on an earlier axis.
    public struct Move: Hashable, Sendable {
        /// More than 1 while the start stays and there is more and more time to show: the bars are squeezed to the left.
        public let scale: Double
        /// How many bars further to the right the first one stood.
        public let offset: Double

        /// In bars from the left. A bar's own middle is half a bar after its place.
        public func before(_ place: Double) -> Double { place * scale + offset }
        /// Nobody would see that anything moved.
        public func isStill(over count: Int) -> Bool { abs(before(0)) < 0.05 && abs(before(Double(count)) - Double(count)) < 0.05 }
    }

    /// How the bars got here since `earlier`: time moved on, or the same stretch of time grew. None when they stand for
    /// something else now, or for a time so much later that nothing leads from one to the other.
    public func move(since earlier: BarAxis) -> Move? {
        let move = Move(scale: width / earlier.width, offset: start.timeIntervalSince(earlier.start) / earlier.width)
        guard (0.9...4).contains(move.scale), (-0.5...8).contains(move.offset) else { return nil }
        return move
    }
}

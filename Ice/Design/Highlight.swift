import AppKit
import SwiftUI

/// The highlight of a list. There is one, and it goes from row to row with the pointer or the arrow keys, so the eye can
/// follow it. Each row says where it is and what happens to it, and `HighlightGround` is drawn once under all of them.
@Observable final class Highlight {
    private struct Row {
        var frame = CGRect.zero
        /// It is on its way, and `TravellingGround` has the highlight.
        var isEmpty = false
    }

    private(set) var frame = CGRect.zero
    private(set) var isShown = false
    /// The arrow keys are on it, it is the one chosen, or it is being pressed.
    private(set) var isStrong = false
    private(set) var isLifted = false
    /// How it gets to `frame`. Not at all when it wasn't anywhere before.
    private(set) var motion: Animation?

    @ObservationIgnored private var rows: [UUID: Row] = [:]
    @ObservationIgnored private var chosen: UUID?
    @ObservationIgnored private var pointed: UUID?
    @ObservationIgnored private var pressed: UUID?
    @ObservationIgnored private var current: UUID?
    @ObservationIgnored private var leftAt: ContinuousClock.Instant?

    nonisolated static let space = "highlight"

    /// Where the pointer was when an arrow key was pressed. Rows that scroll under a resting pointer don't take the highlight.
    private static var resting: CGPoint?
    static func keysMoved() { resting = NSEvent.mouseLocation }
    static var isPointerResting: Bool {
        guard let resting else { return false }
        if resting == NSEvent.mouseLocation { return true }
        Self.resting = nil
        return false
    }

    func place(_ id: UUID, _ frame: CGRect) {
        let before = rows[id]?.frame
        guard before != frame else { return }
        rows[id, default: Row()].frame = frame
        guard id == current else { return }
        // It waited for its row to be laid out, or goes along with it when others come and go. A window that changes its
        // size takes it along at once.
        if before == nil { return show(id) }
        motion = before?.minY == frame.minY || Theme.reducesMotion ? nil : Theme.enter
        self.frame = frame
    }

    func forget(_ id: UUID) {
        rows[id] = nil
        if pointed == id { pointed = nil }
        if pressed == id { pressed = nil }
        if chosen == id { chosen = nil }
        update()
    }

    func point(_ id: UUID, _ isInside: Bool) {
        guard isInside ? pointed != id : pointed == id else { return }
        pointed = isInside ? id : nil
        update()
    }

    func choose(_ id: UUID, _ isChosen: Bool) {
        guard isChosen ? chosen != id : chosen == id else { return }
        chosen = isChosen ? id : nil
        // The arrow keys went on from there.
        if isChosen { pointed = nil }
        update()
    }

    func press(_ id: UUID, _ isPressed: Bool) {
        guard isPressed || pressed == id else { return }
        pressed = isPressed ? id : nil
        update()
    }

    func lift(_ id: UUID, _ isEmpty: Bool) {
        rows[id, default: Row()].isEmpty = isEmpty
        if id == current { isLifted = isEmpty }
    }

    private func update() {
        let next = pressed ?? pointed ?? chosen
        guard let next else {
            if isShown { leftAt = .now }
            current = nil
            isShown = false
            return
        }
        if next != current { show(next) }
        let isStrong = next == pressed || next == chosen
        if self.isStrong != isStrong { self.isStrong = isStrong }
    }

    private func show(_ id: UUID) {
        // Between two rows there can be a gap, and the pointer is over none of them for a moment.
        let wasHere = isShown || leftAt.map { .now - $0 < .seconds(Theme.fastSeconds) } ?? false
        current = id
        guard let row = rows[id], row.frame != .zero else { return }
        motion = wasHere && !isLifted && !Theme.reducesMotion ? Theme.follow : nil
        frame = row.frame
        isLifted = row.isEmpty
        isShown = true
    }
}

/// Under the rows of a list.
private struct HighlightGround: View {
    let highlight: Highlight

    var body: some View {
        Ground(frame: highlight.frame)
            .fill(highlight.isStrong ? Theme.raised : Theme.surface)
            // Innermost, so that it alone decides how the highlight gets there. The others are about its colour.
            .animation(highlight.motion, value: highlight.frame)
            .animation(Theme.fast, value: highlight.isStrong)
            .opacity(highlight.isShown ? 1 : 0)
            .animation(Theme.fast, value: highlight.isShown)
            // The line that leaves takes it along, and brings it back. Neither of the two fades.
            .opacity(highlight.isLifted ? 0 : 1)
            .animation(nil, value: highlight.isLifted)
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }

    private struct Ground: Shape {
        var frame: CGRect

        nonisolated var animatableData: CGRect.AnimatableData {
            get { frame.animatableData }
            set { frame.animatableData = newValue }
        }

        nonisolated func path(in _: CGRect) -> Path { Path(roundedRect: frame, cornerRadius: Theme.corner, style: .continuous) }
    }
}

private struct Highlighted: ViewModifier {
    @State private var highlight = Highlight()

    func body(content: Content) -> some View {
        content
            .environment(highlight)
            .background(alignment: .topLeading) { HighlightGround(highlight: highlight) }
            .coordinateSpace(.named(Highlight.space))
    }
}

extension View {
    /// Goes around the rows of a list, which have `RowButtonStyle`.
    func highlighted() -> some View { modifier(Highlighted()) }
}

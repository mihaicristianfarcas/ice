import IceKit
import SwiftUI

/// The whole connection in plain words. The bright parts lead to their stop on the line.
struct Sentence: View {
    let story: FlowStory
    let pick: (FlowStory.StopKind) -> Void
    @State private var hovered: FlowStory.StopKind?

    var body: some View {
        WordFlow(lineSpacing: Theme.titleLeading) {
            ForEach(words) { word in
                HStack(spacing: 0) {
                    ForEach(Array(word.pieces.enumerated()), id: \.offset) { _, piece in
                        if let stop = piece.stop {
                            Text(piece.text)
                                .foregroundStyle(hovered == stop ? Theme.accent : Theme.text)
                                .animation(Theme.fast, value: hovered == stop)
                                .onHover { hovered = $0 ? stop : hovered == stop ? nil : hovered }
                                .onTapGesture { pick(stop) }
                                .pointerStyle(.link)
                        } else {
                            Text(piece.text).foregroundStyle(Theme.muted)
                        }
                    }
                }
                .layoutValue(key: Joins.self, value: word.joins)
                .transition(.appear)
            }
        }
        .font(Theme.title)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(story.plainSentence)
        .accessibilityAddTraits(.isStaticText)
    }

    /// Words, each made of one or more pieces: in "gh, which" the comma belongs to the first word but isn't bright.
    private struct Word: Identifiable {
        var pieces: [FlowStory.Phrase]
        /// Follows the one before without a space.
        var joins = false
        /// Itself and all words before it. So when the sentence goes on in another way, everything from there on is
        /// new and fades in. Numbers don't count: they change every second.
        var id = 0
    }

    private var words: [Word] {
        var words: [Word] = []
        var continues = false
        for phrase in story.sentence {
            let parts = phrase.text.split(separator: " ", omittingEmptySubsequences: false)
            for (index, part) in parts.enumerated() {
                if index > 0 { continues = false }
                guard !part.isEmpty else { continue }
                // "72 KB" is one word: a number never ends a line without what it counts.
                let isUnit = index > 0 && parts[index - 1].first?.isNumber == true && parts[index - 1].allSatisfy { $0.isNumber || $0 == "." }
                for (order, text) in Self.breakable((isUnit ? "\u{00A0}" : "") + part).enumerated() {
                    let piece = FlowStory.Phrase(text: text, stop: phrase.stop)
                    if order == 0, continues || isUnit, !words.isEmpty {
                        words[words.count - 1].pieces.append(piece)
                    } else {
                        words.append(Word(pieces: [piece], joins: order > 0))
                    }
                }
                continues = true
            }
        }
        var hasher = Hasher()
        for index in words.indices {
            for piece in words[index].pieces { hasher.combine(piece.text.filter { !$0.isNumber && $0 != "." }) }
            hasher.combine(index)
            let soFar = hasher
            words[index].id = soFar.finalize()
        }
        return words
    }

    /// A long host name may go on to the next line after a dot, a hyphen or a colon.
    private static func breakable(_ word: String) -> [String] {
        guard word.count > 24 else { return [word] }
        return word.split(after: { ".-:/".contains($0) })
    }
}

private extension String {
    func split(after isEnd: (Character) -> Bool) -> [String] {
        var parts = [""]
        for character in self {
            parts[parts.count - 1].append(character)
            if isEnd(character) { parts.append("") }
        }
        return parts.filter { !$0.isEmpty }
    }
}

private nonisolated struct Joins: LayoutValueKey {
    static let defaultValue = false
}

/// Lays words out like a paragraph.
private struct WordFlow: Layout {
    /// A space in the title's size.
    var wordSpacing: CGFloat = 6
    var lineSpacing: CGFloat

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let rows = arrange(subviews, width: proposal.width ?? .infinity)
        return CGSize(width: rows.map(\.width).max() ?? 0, height: rows.last.map { $0.y + $0.height } ?? 0)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        for row in arrange(subviews, width: bounds.width) {
            for item in row.items {
                subviews[item.index].place(
                    at: CGPoint(x: bounds.minX + item.x, y: bounds.minY + row.y), anchor: .topLeading,
                    proposal: ProposedViewSize(width: item.size.width, height: item.size.height)
                )
            }
        }
    }

    private struct Row {
        var y: CGFloat
        var width: CGFloat = 0
        var height: CGFloat = 0
        var items: [(index: Int, x: CGFloat, size: CGSize)] = []
    }

    private func arrange(_ subviews: Subviews, width: CGFloat) -> [Row] {
        var rows: [Row] = [Row(y: 0)]
        for index in subviews.indices {
            var size = subviews[index].sizeThatFits(.unspecified)
            // A part wider than the page breaks inside itself.
            if size.width > width { size = subviews[index].sizeThatFits(ProposedViewSize(width: width, height: nil)) }
            var x = rows[rows.count - 1].items.isEmpty ? 0 : rows[rows.count - 1].width + (subviews[index][Joins.self] ? 0 : wordSpacing)
            if x > 0, x + size.width > width {
                rows.append(Row(y: rows[rows.count - 1].y + rows[rows.count - 1].height + lineSpacing))
                x = 0
            }
            rows[rows.count - 1].items.append((index, x, size))
            rows[rows.count - 1].width = x + size.width
            rows[rows.count - 1].height = max(rows[rows.count - 1].height, size.height)
        }
        return rows
    }
}

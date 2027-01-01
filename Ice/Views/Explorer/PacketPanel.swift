import IceKit
import SwiftUI

/// One packet, unwrapped layer by layer. Picking a layer lights up the bytes it is made of.
struct PacketPanel: View {
    let row: SnifferPacketRow
    let isReceived: Bool?
    @State private var chosen: String?
    /// Leaves the bytes beside it exactly the room of sixteen in a row.
    private static let layerWidth: CGFloat = 180

    var body: some View {
        let layers = PacketDescriber.sections(for: row.decoded, data: row.data, linkType: row.linkType, wireLength: row.wireLength)
        let current = layers.first { $0.id == chosen } ?? layers.last { $0.byteRange != nil } ?? layers.last

        VStack(alignment: .leading, spacing: Theme.apart) {
            PanelTitle(text: PlainWords.packet(row.decoded, data: row.data))
            Text(sentence).font(Theme.body).foregroundStyle(Theme.muted)
            HStack(alignment: .top, spacing: Theme.apart) {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(layers) { layer in
                        LayerButton(layer: layer, isCurrent: layer.id == current?.id) { chosen = layer.id }
                    }
                }
                .highlighted()
                .frame(width: Self.layerWidth, alignment: .leading)
                // Its rows are taller than the facts beside them, and the first words of both stand on one line.
                .padding(.top, (LineGeometry.nameLine - Theme.control) / 2)
                if let current {
                    VStack(alignment: .leading, spacing: Theme.apart) {
                        FactList(facts: current.fields.map { FlowStory.Fact($0.name, $0.value) })
                        ByteView(data: row.data, lit: current.byteRange)
                    }
                    .renewed(on: current.id)
                }
            }
            .frame(maxWidth: Theme.column, alignment: .leading)
        }
        .onChange(of: row.number) { chosen = nil }
    }

    private var sentence: String {
        let direction = isReceived.map { $0 ? "Received" : "Sent" } ?? "Seen"
        let when = row.relativeTime > 0 ? "\(PlainWords.duration(row.relativeTime)) into the recording" : "first in the recording"
        return "\(direction) \(when), \(PlainWords.bytes(UInt64(row.wireLength)))"
    }
}

private struct LayerButton: View {
    let layer: PacketSection
    let isCurrent: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(layer.title)
                .font(Theme.name)
                .foregroundStyle(isCurrent ? Theme.accent : Theme.muted)
                .animation(Theme.fast, value: isCurrent)
                .lineLimit(2)
                .padding(.vertical, Theme.tight)
                .frame(maxWidth: .infinity, minHeight: Theme.control, alignment: .leading)
        }
        .buttonStyle(RowButtonStyle(isSelected: isCurrent))
        .accessibilityAddTraits(isCurrent ? .isSelected : [])
    }
}

/// Offset, bytes, text. The lit range belongs to the chosen layer.
private struct ByteView: View {
    let data: Data
    let lit: Range<Int>?

    var body: some View {
        ScrollView(.horizontal) {
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(PacketDescriber.hexRows(for: data, maxBytes: 4_096)) { row in
                    Text(line(row)).font(Theme.code)
                }
            }
            .textSelection(.enabled)
            .padding(Theme.near)
        }
        .softEdges()
        .background(Theme.surface, in: .rect(cornerRadius: Theme.corner, style: .continuous))
        .accessibilityLabel("Bytes of this packet")
    }

    private func line(_ row: HexDumpRow) -> AttributedString {
        var text = AttributedString(String(format: "%04x  ", row.offset))
        text.foregroundColor = Theme.muted
        for index in 0..<16 {
            var piece = AttributedString(index < row.bytes.count ? String(format: "%02x ", row.bytes[index]) : "   ")
            piece.foregroundColor = color(row.offset + index)
            text += piece
        }
        text += AttributedString(" ")
        for (index, byte) in row.bytes.enumerated() {
            var piece = AttributedString((32..<127).contains(byte) ? String(UnicodeScalar(byte)) : ".")
            piece.foregroundColor = color(row.offset + index)
            text += piece
        }
        return text
    }

    private func color(_ offset: Int) -> Color { lit?.contains(offset) == true ? Theme.accent : Theme.muted }
}

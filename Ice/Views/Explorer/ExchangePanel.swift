import IceKit
import SwiftUI

/// One request and its answer.
struct ExchangePanel: View {
    let exchange: HTTPExchange
    @State private var showsHeaders = false

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.apart) {
            PanelTitle(text: "\(exchange.method) \(address[0])")
            FactList(facts: facts)
            HStack(spacing: Theme.near) {
                CopyButton(title: "Copy as cURL") { PayloadFormatter.curlCommand(for: exchange) }
                Button("Save as HAR…") {
                    guard let data = try? HARExporter.exportJSON(exchanges: [exchange]) else { return }
                    IceFileExporter.save(data: data, defaultFilename: "request.har", allowedTypes: [.json])
                }
            }
            .buttonStyle(.quiet)
            if address.count > 1 { ReadableBlock(title: "Sent in the address", content: ReadableText(query: address[1])) }
            BodyBlock(title: "Sent", data: exchange.requestBody, total: exchange.requestBodyTotalBytes, headers: exchange.requestHeaders)
            BodyBlock(title: "Received", data: exchange.responseBody, total: exchange.responseBodyTotalBytes, headers: exchange.responseHeaders)
            if !exchange.webSocketFrames.isEmpty { messages }
            Button(showsHeaders ? "Hide headers" : "Show headers") { showsHeaders.toggle() }
                .buttonStyle(.text)
                .renewed(on: showsHeaders)
            if showsHeaders {
                Group {
                    headers("Request headers", exchange.requestHeaders)
                    headers("Response headers", exchange.responseHeaders)
                }
                .transition(.appear)
            }
        }
        .settles(on: showsHeaders)
    }

    /// The path, and what was asked with it.
    private var address: [Substring] { exchange.path.split(separator: "?", maxSplits: 1).filter { !$0.isEmpty } }

    static func outcome(_ exchange: HTTPExchange) -> String {
        guard let status = exchange.statusCode else { return "No answer yet" }
        let time = exchange.durationMs.map { ", \(PlainWords.shortDuration($0 / 1_000))" } ?? ""
        return "\(status) \(exchange.statusReason ?? "")".trimmingCharacters(in: .whitespaces) + time
    }

    private var facts: [FlowStory.Fact] {
        [
            exchange.host.map { FlowStory.Fact("To", $0) },
            FlowStory.Fact("Answer", exchange.statusCode.map { "\($0) \(exchange.statusReason ?? "")".trimmingCharacters(in: .whitespaces) } ?? "None yet"),
            exchange.durationMs.map { FlowStory.Fact("Took", PlainWords.duration($0 / 1_000)) },
            FlowStory.Fact("At", PlainWords.moment(exchange.timestamp))
        ].compactMap(\.self)
    }

    private var messages: some View {
        InsideList(title: PlainWords.count(exchange.webSocketFrames.count, "message")) {
            ForEach(exchange.webSocketFrames) { MessageRow(frame: $0) }
        }
    }

    @ViewBuilder private func headers(_ title: String, _ list: [HTTPHeader]) -> some View {
        if !list.isEmpty {
            VStack(alignment: .leading, spacing: Theme.near) {
                Text(title).font(Theme.name).foregroundStyle(Theme.text)
                FactList(facts: list.map { FlowStory.Fact($0.name, $0.value, code: true) }, labelWidth: 200)
            }
        }
    }
}

/// Something that was sent or received, laid out to be read.
struct ReadableBlock: View {
    let title: String
    var note: String?
    let content: ReadableText

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.near) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.near) {
                Text(title).font(Theme.name).foregroundStyle(Theme.text)
                if let note { Text(note).font(Theme.small).foregroundStyle(Theme.muted) }
                Spacer()
                CopyButton(title: "Copy", alignment: .trailing) { content.text }.buttonStyle(.text)
            }
            CodeBlock(content: content)
        }
        .frame(maxWidth: Theme.column, alignment: .leading)
    }
}

/// A view of its own, so that it is laid out once and not each time something around it changes.
private struct BodyBlock: View {
    let title: String
    let data: Data
    let total: Int
    let headers: [HTTPHeader]

    var body: some View {
        if total > 0, !data.isEmpty {
            let content = ReadableText(data, type: header("content-type"), encoding: header("content-encoding"))
            ReadableBlock(title: "\(title) \(PlainWords.bytes(UInt64(total)))", note: note(content), content: content)
        } else if total > 0 {
            Text("\(title) \(PlainWords.bytes(UInt64(total)))").font(Theme.name).foregroundStyle(Theme.text)
        }
    }

    private func note(_ content: ReadableText) -> String? {
        if let bytes = content.bytes {
            if let packing = bytes.packing { return "Packed with \(packing), which Ice can’t open, so these are its bytes" }
            return "\(bytes.kind ?? "Not text"), so these are its bytes"
        }
        if data.count < total { return "The first \(PlainWords.bytes(UInt64(data.count)))" }
        return content.isCut ? "Only the beginning" : nil
    }

    private func header(_ name: String) -> String? { headers.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.value }
}

/// One message of an open line. It opens in place, because the next one often answers it.
private struct MessageRow: View {
    let frame: WebSocketFrameInfo
    @State private var isOpen = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            InsideRow { isOpen.toggle() } content: {
                Text(frame.isOutbound ? "Sent" : "Received").frame(width: Theme.cell, alignment: .leading)
                summary.foregroundStyle(Theme.text).opacity(isOpen ? 0 : 1)
                Spacer(minLength: Theme.apart)
                Text(PlainWords.bytes(UInt64(frame.payloadSize))).monospacedDigit()
            }
            .accessibilityValue(isOpen ? "Open" : "Closed")
            if isOpen {
                CodeBlock(content: ReadableText(Data(frame.payloadPreview.utf8)))
                    .padding(.top, Theme.tight)
                    .padding(.bottom, Theme.near)
                    .transition(.appear)
            }
        }
        .settles(on: isOpen)
    }

    private var summary: Text {
        switch frame.opcode {
        case "text": Text(frame.payloadPreview.prefix(200)).font(Theme.code)
        case "binary": Text("Not text")
        default: Text(frame.opcode.capitalized)
        }
    }
}

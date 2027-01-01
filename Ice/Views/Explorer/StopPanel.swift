import IceKit
import SwiftUI

/// What happened at one stop: a headline, a few facts, and the rest behind "More".
struct StopPanel: View {
    let store: IceStore
    let trace: Explorer.Trace
    let stop: FlowStory.Stop
    @State private var showsDetails = false

    private var flow: NetworkFlow { trace.flow }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.apart) {
            PanelTitle(text: stop.headline)
            ForEach(stop.flags) { flag in
                FlagNote(flag: flag, app: trace.story.app.name, isLoud: PlainWords.isWorthALook(flag, in: flow)) {
                    store.accept(flag, for: flow)
                }
                .transition(.appear)
            }
            if !stop.facts.isEmpty || showsDetails {
                FactList(facts: facts, grows: true).transition(.appear)
            }
            if !stop.details.isEmpty {
                Button(showsDetails ? "Less" : "More") { showsDetails.toggle() }
                    .buttonStyle(.text)
                    .renewed(on: showsDetails)
            }
            if stop.kind == .started, flow.process.binarySHA256 != nil { trust.transition(.appear) }
            if stop.kind == .talked { TalkPanel(store: store, trace: trace) }
        }
        .settles(on: [
            stop.flags.count, facts.count, stop.details.isEmpty ? 0 : 1, flow.process.binarySHA256 == nil ? 0 : 1,
            // Inside the Talked stop: the first request or packet, a recording that begins, and why one can't.
            flow.httpExchanges.isEmpty ? 0 : 1, store.recordedFlowID == flow.id ? 1 : 0, store.snifferStore.errorBanner == nil ? 0 : 1
        ])
    }

    private var facts: [FlowStory.Fact] { stop.facts + (showsDetails ? stop.details : []) }
}

extension StopPanel {
    /// Remembers this exact file, so a swapped one is noticed. Who signed it and where it lives aren't pointed out any more.
    @ViewBuilder private var trust: some View {
        let isTrusted = store.isBinaryPinned(flow.process.executablePath)
        HStack(spacing: Theme.near) {
            Button(isTrusted ? "Stop watching this file" : "Watch this file") { store.toggleBinaryPin(for: flow.process) }
                .buttonStyle(.quiet)
                .renewed(on: isTrusted)
            Text(isTrusted
                ? "Ice takes this exact file as fine, and tells you if it’s ever replaced."
                : "Ice then takes this exact file as fine, and tells you if it’s ever replaced.")
                .font(Theme.body)
                .foregroundStyle(Theme.muted)
                .renewed(on: isTrusted)
        }
        .settles(on: isTrusted)
    }
}

/// Inside the Talked stop: requests when Ice can read them, packets when they were recorded.
private struct TalkPanel: View {
    let store: IceStore
    let trace: Explorer.Trace
    @Environment(\.openSettings) private var openSettings

    private var flow: NetworkFlow { trace.flow }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.section) {
            if !flow.httpExchanges.isEmpty {
                InsideList(title: PlainWords.count(flow.httpExchanges.count, "request")) {
                    ForEach(flow.httpExchanges) { exchange in
                        InsideRow { store.explorer.open(exchange: exchange.id) } content: {
                            Text(exchange.method).frame(width: Theme.cell, alignment: .leading)
                            Text(exchange.path).foregroundStyle(Theme.text).truncationMode(.middle)
                            Spacer(minLength: Theme.apart)
                            Text(ExchangePanel.outcome(exchange))
                                .foregroundStyle((exchange.statusCode ?? 0) >= 400 ? Theme.danger : Theme.muted)
                        }
                    }
                }
                .transition(.appear)
            } else {
                reading.transition(.appear)
            }
            packets.transition(.appear)
        }
    }

    @ViewBuilder private var reading: some View {
        let isOn = store.isReading(flow)
        if trace.story.stop(.secured)?.label == "Secured" {
            let text: String = if flow.transportProtocol == .udp {
                if flow.remotePort == 443 {
                    store.isHTTP3FallbackEnabled && isOn
                        ? "What was said is encrypted over HTTP/3. New connections \(store.whatIsRead(flow)) switch to HTTP/2 so Ice can read them."
                        : "What was said is encrypted over HTTP/3. Turn on “Read HTTP/3 as HTTP/2” under Reading in Settings to read new ones."
                } else {
                    "What was said is encrypted over UDP, and Ice can’t read that."
                }
            } else if isOn {
                "Ice reads new connections \(store.whatIsRead(flow)), but it didn’t read this one."
            } else {
                "What was said is encrypted. Ice can read new connections from \(trace.story.app.name) if you allow it."
            }
            Text(text)
                .font(Theme.body)
                .foregroundStyle(Theme.muted)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: Theme.measure, alignment: .leading)
                .renewed(on: "\(isOn) \(store.isHTTP3FallbackEnabled)")
        }
    }

    @ViewBuilder private var packets: some View {
        let sniffer = store.snifferStore
        if store.recordedFlowID == flow.id {
            let rows = sniffer.rows
            if let error = sniffer.errorBanner {
                HStack(spacing: Theme.near) {
                    Text(error).font(Theme.body).foregroundStyle(Theme.muted).fixedSize(horizontal: false, vertical: true)
                    if sniffer.needsExtension {
                        Button("Open settings") { store.settingsTab = .general; openSettings() }.buttonStyle(.text)
                    }
                }
                .frame(maxWidth: Theme.measure, alignment: .leading)
            }
            if sniffer.errorBanner == nil || !rows.isEmpty {
                InsideList(title: rows.isEmpty ? "Waiting for the first packet" : PlainWords.count(rows.count, "packet")) {
                    ForEach(rows.suffix(500)) { row in
                        InsideRow { store.explorer.open(packet: row.number) } content: {
                            Text(PlainWords.shortDuration(row.relativeTime)).monospacedDigit().frame(width: Theme.cell, alignment: .leading)
                            Text(RecordingScope.isReceived(row.decoded, in: flow) ? "Received" : "Sent").frame(width: Theme.cell, alignment: .leading)
                            Text(PlainWords.packet(row.decoded, data: row.data)).foregroundStyle(Theme.text).truncationMode(.tail)
                            Spacer(minLength: Theme.apart)
                            Text(PlainWords.bytes(UInt64(row.wireLength))).monospacedDigit()
                        }
                    }
                }
            }
        }
    }
}

/// A short list inside a stop.
struct InsideList<Rows: View>: View {
    let title: String
    @ViewBuilder let rows: Rows

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.tight) {
            Text(title).font(Theme.name).foregroundStyle(Theme.text).monospacedDigit()
            LazyVStack(alignment: .leading, spacing: 0) { rows }.highlighted()
        }
        .frame(maxWidth: Theme.column, alignment: .leading)
    }
}

struct InsideRow<Content: View>: View {
    let action: () -> Void
    @ViewBuilder let content: Content

    var body: some View {
        Button(action: action) {
            HStack(spacing: Theme.near) { content }
                .font(Theme.body)
                .foregroundStyle(Theme.muted)
                .lineLimit(1)
                .frame(height: Theme.control)
        }
        .buttonStyle(.row)
    }
}

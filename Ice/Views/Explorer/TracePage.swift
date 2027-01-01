import AppKit
import IceKit
import SwiftUI

/// One connection from start to finish.
struct TracePage: View {
    let store: IceStore
    let page: Explorer.Page
    let index: Int
    let width: CGFloat
    /// Another line was opened while this one was on its way home. Only the line is left, and it fades with its list.
    let kept: Explorer.Drawn.Kept?

    private var explorer: Explorer { store.explorer }

    var body: some View {
        if let trace = kept == nil ? explorer.trace : kept?.trace {
            let isOpen = kept == nil && explorer.depth > index
            let isCovered = kept != nil && explorer.depth > index
            let travels = page.line != nil && !explorer.reducesMotion
            ZStack(alignment: .topLeading) {
                if kept == nil {
                    ScrollView {
                        ZStack(alignment: .topLeading) { inside(trace) }
                            // However it was opened: by a click, a key, or a button below.
                            .animation(Theme.enter, value: explorer.opened(in: trace))
                            .pageMargins(width: width)
                            .padding(.vertical, Theme.section)
                    }
                    .softEdges()
                    .padding(.top, ExplorerView.headTop + LineGeometry.traceHeight)
                    .padding(.bottom, ExplorerView.footerHeight)
                    .animation(isOpen ? Theme.enterAfter : Theme.fast) { $0.opacity(isOpen ? 1 : 0) }
                    // Hangs from the line and comes along with it.
                    .offset(y: travels && !isOpen ? page.top - ExplorerView.headTop : 0)
                    .allowsHitTesting(isOpen)
                }

                OpenLine(
                    openness: travels && !isOpen ? 0 : 1, top: travels && !isOpen ? page.top : ExplorerView.headTop,
                    width: width, isSelected: explorer.selection[index] == page.line?.id, page: page, hasName: explorer.hasName(page),
                    trace: trace, stop: kept == nil ? explorer.stop : nil, isOpen: isOpen, pick: pick,
                    openApp: { explorer.openApp() }, openSite: { explorer.openSite() },
                    turnAround: kept == nil && !isOpen ? { explorer.arrive(page) } : nil
                )
                .offset(x: Theme.margin)

                if kept == nil {
                    TraceFooter(store: store, trace: trace)
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottom)
                        .animation(isOpen ? Theme.enterAfter : Theme.fast) { $0.opacity(isOpen ? 1 : 0) }
                        .allowsHitTesting(isOpen)
                }
            }
            .opacity(!isCovered && (travels || isOpen) ? 1 : 0)
            .animation(isCovered ? Theme.fast : Theme.enterAfter, value: isCovered)
            .accessibilityHidden(kept != nil)
            // Without the travelling line, one screen leaves before the other arrives.
            .transaction(value: isOpen) { if !travels { $0.animation = isOpen ? Theme.enterAfter : Theme.fast } }
        }
    }

    /// Clicking the stop you are on goes back to the whole sentence.
    private func pick(_ kind: FlowStory.StopKind) {
        withAnimation(Theme.enter) { explorer.go(to: explorer.stop == kind ? nil : kind) }
    }

    /// One thing at a time: the sentence, or one stop, or one thing inside it.
    @ViewBuilder private func inside(_ trace: Explorer.Trace) -> some View {
        let enter = AnyTransition.appear(from: explorer.reducesMotion ? 0 : CGFloat(explorer.stepDirection) * Theme.near)
        if let id = explorer.exchangeID, let exchange = trace.flow.httpExchanges.first(where: { $0.id == id }) {
            ExchangePanel(exchange: exchange).id(id).transition(enter)
        } else if let number = explorer.packetNumber, let row = store.snifferStore.rows.first(where: { $0.number == number }) {
            PacketPanel(row: row, isReceived: RecordingScope.isReceived(row.decoded, in: trace.flow)).id(number).transition(enter)
        } else if let stop = explorer.stop.flatMap(trace.story.stop) {
            StopPanel(store: store, trace: trace, stop: stop).id("\(trace.flow.id)\(stop.kind)").transition(enter)
        } else {
            Sentence(story: trace.story, pick: pick)
                .frame(maxWidth: Theme.column, alignment: .leading)
                .id(trace.flow.id)
                .transition(enter)
        }
    }
}

/// What can be done with this connection, and the way to its neighbours.
private struct TraceFooter: View {
    let store: IceStore
    let trace: Explorer.Trace

    @Environment(\.openSettings) private var openSettings

    private var flow: NetworkFlow { trace.flow }
    private var explorer: Explorer { store.explorer }

    var body: some View {
        let isRuled = store.blockingRule(for: flow) != nil, isRecording = store.isRecording(flow), isReading = store.isReading(flow)
        // Where it already reads, this is where the reader stops it.
        let canRead = isReading || trace.story.stop(.secured)?.label == "Secured" && flow.httpExchanges.isEmpty
        HStack(spacing: Theme.near) {
            block.transition(.appear)
            if canRead { read.transition(.appear) }
            if flow.state != .blocked {
                Button(isRecording ? "Stop recording" : "Record packets") {
                    if store.isRecording(flow) { return store.stopRecording() }
                    store.recordPackets(of: flow)
                    withAnimation(Theme.enter) { explorer.go(to: .talked) }
                }
                .help(flow.state == .active ? "Records this connection only" : "This one is over, so Ice records what goes to \(trace.story.host) next")
                .renewed(on: isRecording)
            }
            share
            Spacer(minLength: Theme.apart)
            if trace.siblings.count > 1 {
                Text("\(trace.position + 1) of \(trace.siblings.count)")
                    .font(Theme.body)
                    .monospacedDigit()
                    .foregroundStyle(Theme.muted)
                    .help("Connections from \(trace.story.app.name) to \(trace.story.site.name)")
                Button("Earlier") { explorer.stepConnection(-1) }
                    .disabled(trace.position == 0)
                Button("Later") { explorer.stepConnection(1) }
                    .disabled(trace.position == trace.siblings.count - 1)
            }
        }
        .buttonStyle(.quiet)
        .settles(on: [isRuled, isRecording, isReading, canRead, flow.state == .blocked])
        .padding(.horizontal, Theme.margin)
        .frame(height: ExplorerView.footerHeight)
        .background(Theme.page)
    }

    @ViewBuilder private var block: some View {
        if let rule = store.blockingRule(for: flow) {
            Button("Allow again") { store.deleteFirewallRule(id: rule.id) }
        } else {
            Menu("Block") {
                Section(trace.story.host) {
                    Button("For 15 minutes") { store.block(host: flow.displayDestination, minutes: 15) }
                    Button("For an hour") { store.block(host: flow.displayDestination, minutes: 60) }
                    Button("Until I allow it") { store.block(host: flow.displayDestination) }
                }
                Section("Everything from \(trace.story.app.name)") {
                    Button("For 15 minutes") { store.block(app: flow.process, minutes: 15) }
                    Button("For an hour") { store.block(app: flow.process, minutes: 60) }
                    Button("Until I allow it") { store.block(app: flow.process) }
                }
            }
            .menuLikeButton()
        }
    }

    @ViewBuilder private var read: some View {
        if store.isReading(flow) {
            Button("Stop reading") { _ = store.toggleReading(flow) }
        } else {
            Menu("Read what’s inside") {
                Button("Everything from \(trace.story.app.name)") { startReading(onlyHost: false) }
                Button("Only \(trace.story.host)") { startReading(onlyHost: true) }
            }
            .menuLikeButton()
            .help("Decrypts new connections, on this Mac only")
        }
    }

    private func startReading(onlyHost: Bool) {
        guard !store.toggleReading(flow, onlyHost: onlyHost) else { return }
        store.settingsTab = .reading
        openSettings()
    }

    private var share: some View {
        Menu("Copy") {
            Button("As a sentence") { copy(trace.story.plainSentence) }
            Button("Address") { copy(flow.remoteHost) }
            Button("As JSON") { copy(json.map { String(decoding: $0, as: UTF8.self) } ?? "") }
            Divider()
            Button("Save as JSON…") {
                if let json { IceFileExporter.save(data: json, defaultFilename: "connection.json", allowedTypes: [.json]) }
            }
            if !flow.httpExchanges.isEmpty {
                Button("Save requests as HAR…") {
                    guard let data = try? HARExporter.exportJSON(exchanges: flow.httpExchanges) else { return }
                    IceFileExporter.save(data: data, defaultFilename: "requests.har", allowedTypes: [.json])
                }
            }
        }
        .menuLikeButton()
    }

    private var json: Data? { try? ForensicExporter.exportFlowsJSON([flow]) }

    private func copy(_ text: String) {
        NSPasteboard.copy(text)
        explorer.say("Copied.")
    }
}

import AppKit
import IceKit
import SwiftUI
import UniformTypeIdentifiers

/// Every packet on a network, for when one connection isn't enough. Works like the main window: a list, and the
/// inside of whatever is clicked.
struct PacketsWindow: View {
    @Bindable var sniffer: PacketSnifferStore
    @State private var opened: UInt64?
    @State private var conversation: ReassembledStream?
    @FocusState private var isFilterFocused: Bool

    /// An address with its port, and once more with “to” in front.
    private static let appWidth: CGFloat = 120, fromWidth: CGFloat = 150, toWidth: CGFloat = 170

    var body: some View {
        GeometryReader { proxy in
            let width = max(480, proxy.size.width - 2 * Theme.margin)
            ZStack(alignment: .topLeading) {
                Theme.page
                // One screen leaves before the other arrives.
                list(width: width)
                    .opacity(opened == nil ? 1 : 0)
                    .animation(opened == nil ? Theme.enterAfter : Theme.fast, value: opened == nil)
                    .allowsHitTesting(opened == nil)
                    .accessibilityHidden(opened != nil)
                if let row {
                    packet(row, width: width)
                        .transition(.asymmetric(insertion: .opacity.animation(Theme.enterAfter), removal: .opacity.animation(Theme.fast)))
                }
            }
        }
        .ignoresSafeArea()
        .background(KeyCatcher(handle: handle))
        .onAppear { sniffer.refreshInterfaces() }
    }

    private var row: SnifferPacketRow? { opened.flatMap { number in sniffer.rows.first { $0.number == number } } }

    // MARK: List

    private func list(width: CGFloat) -> some View {
        VStack(alignment: .leading, spacing: Theme.near) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.apart) {
                Text(count).font(Theme.title).foregroundStyle(Theme.text).monospacedDigit()
                Spacer()
                networkMenu
                moreMenu
                Button(sniffer.status.isCapturing ? "Stop" : "Record") { sniffer.toggleCapture() }
                    .buttonStyle(.strong)
                    .disabled(sniffer.isStartingOrStopping)
            }
            .frame(height: Theme.heading)
            HStack(alignment: .firstTextBaseline, spacing: Theme.near) {
                kindMenu
                TextField("", text: $sniffer.displayFilter, prompt: Text("Filter, like tls.sni contains example").foregroundStyle(Theme.muted))
                    .textFieldStyle(.plain)
                    .font(Theme.body)
                    .focused($isFilterFocused)
                    .accessibilityLabel("Filter packets")
                // Here and not below, or the list would jump with every half-typed word.
                if let error = sniffer.displayFilterError {
                    Text(error).font(Theme.body).foregroundStyle(Theme.danger).lineLimit(1).layoutPriority(1).help(error).transition(.appear)
                }
            }
            if let problem { Text(problem).font(Theme.body).foregroundStyle(Theme.danger).textSelection(.enabled).transition(.appear) }
            if sniffer.selectedModeKind != .managed, sniffer.selectedInterfaceSupportsMonitor {
                Text("Listening to the air takes this Mac off Wi-Fi until you stop.").font(Theme.body).foregroundStyle(Theme.attention).transition(.appear)
            }
            if sniffer.filteredRows.isEmpty {
                Text(sniffer.rows.isEmpty
                    ? sniffer.status.isCapturing ? "Waiting for the first packet." : "Record a network, or open a capture from the More menu."
                    : "No packet matches the filter.")
                    .font(Theme.body)
                    .foregroundStyle(Theme.muted)
                    .padding(.top, Theme.apart)
                    .transition(.appear)
                Spacer()
            } else {
                rows(width: width).transition(.appear)
            }
        }
        .settles(on: [problem, sniffer.displayFilterError, "\(sniffer.filteredRows.isEmpty)"])
        .padding(.horizontal, Theme.margin)
        .padding(.top, ExplorerView.headTop)
    }

    private func rows(width: CGFloat) -> some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(sniffer.filteredRows) { row in
                    InsideRow { withAnimation(Theme.enter) { opened = row.number } } content: {
                        Text(PlainWords.shortDuration(row.relativeTime)).monospacedDigit().frame(width: Theme.cell, alignment: .leading)
                        if sniffer.hasAnyProcessLabels {
                            Text(row.summary.processLabel ?? "").foregroundStyle(Theme.text).frame(width: Self.appWidth, alignment: .leading)
                        }
                        Text(row.summary.source).frame(width: Self.fromWidth, alignment: .leading).truncationMode(.middle)
                        Text("to \(row.summary.destination)").frame(width: Self.toWidth, alignment: .leading).truncationMode(.middle)
                        Text(row.summary.protocolName).frame(width: Theme.cell, alignment: .leading)
                        Text(PlainWords.packet(row.decoded, data: row.data)).foregroundStyle(row.summary.isBadFCS ? Theme.danger : Theme.text)
                        Spacer(minLength: Theme.near)
                        Text(PlainWords.bytes(UInt64(row.wireLength))).monospacedDigit()
                    }
                }
            }
            .highlighted()
            .pageMargins(width: width)
            .padding(.top, Theme.near)
            .padding(.bottom, Theme.section)
        }
        .softEdges()
        .padding(.horizontal, -Theme.margin)
        .defaultScrollAnchor(.bottom, for: .sizeChanges)
    }

    private var count: String {
        let all = sniffer.rows.count, shown = sniffer.filteredRows.count
        if all == 0 { return "Packets" }
        return shown == all ? PlainWords.count(all, "packet") : "\(PlainWords.number(shown)) of \(PlainWords.count(all, "packet"))"
    }

    private var problem: String? {
        sniffer.errorBanner
            ?? sniffer.bpfValidationError.map { "Ice can’t record with this filter: \($0)" }
    }

    // MARK: Menus

    private func shortName(_ network: NetworkInterfaceInfo) -> String {
        if network.isPktap { return network.name == "pktap,all" ? "All, with app names" : "Wi-Fi, with app names" }
        if network.isWireless { return "Wi-Fi" }
        if network.isLoopback { return "This Mac" }
        return network.name.hasPrefix("utun") ? "Tunnel \(network.name)" : network.name
    }

    private func detail(_ network: NetworkInterfaceInfo) -> String {
        let address = network.addresses.first { !$0.contains(":") } ?? network.addresses.first
        let name = shortName(network)
        return ([name] + (name.contains(network.name) ? [] : [network.name]) + (address.map { [$0] } ?? [])).joined(separator: ", ")
    }

    private var networkMenu: some View {
        Menu(sniffer.availableInterfaces.first { $0.name == sniffer.selectedInterface }.map(shortName) ?? sniffer.selectedInterface) {
            Picker("Network", selection: $sniffer.selectedInterface) {
                ForEach(sniffer.availableInterfaces) { Text(detail($0)).tag($0.name) }
            }
            .pickerStyle(.inline)
            .labelsHidden()
        }
        .buttonStyle(.text)
        .menuLikeButton()
        .disabled(sniffer.status.isCapturing)
        .help("Which network to record")
    }

    /// The kinds that were seen, with how much of the recording each makes up.
    private var kindMenu: some View {
        Menu(sniffer.quickFilter.rawValue) {
            Picker("Kind", selection: $sniffer.quickFilter) {
                ForEach(SnifferQuickFilter.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.inline)
            .labelsHidden()
            if !sniffer.analytics.protocolHierarchy.isEmpty {
                Section("Seen so far") {
                    ForEach(sniffer.analytics.protocolHierarchy.prefix(8)) { stat in
                        Button("\(stat.protocolName), \(Int((stat.packetShare * 100).rounded()))%, \(PlainWords.bytes(stat.totalBytes))") {
                            sniffer.displayFilter = "proto == \"\(stat.protocolName)\""
                        }
                    }
                }
            }
        }
        .buttonStyle(.text)
        .menuLikeButton()
    }

    private var moreMenu: some View {
        Menu("More") {
            Button("Open a capture…", action: openCapture)
            Button("Save all packets…") { save(filteredOnly: false) }.disabled(sniffer.rows.isEmpty)
            Button("Save the filtered packets…") { save(filteredOnly: true) }.disabled(sniffer.filteredRows.count == sniffer.rows.count)
            Divider()
            Button(sniffer.isPaused ? "Show new packets again" : "Hold the list still") { sniffer.isPaused.toggle() }
                .disabled(!sniffer.status.isCapturing)
            Button("Clear") { sniffer.clear() }.disabled(sniffer.rows.isEmpty)
            Divider()
            Toggle("Include traffic meant for other devices", isOn: $sniffer.promiscuous).disabled(sniffer.status.isCapturing)
            if sniffer.selectedInterfaceSupportsMonitor {
                Picker("Listen to", selection: $sniffer.selectedModeKind) {
                    Text("This Mac’s connection").tag(SnifferModeKind.managed)
                    Text("The air, every channel").tag(SnifferModeKind.monitorHopping)
                    Text("The air, one channel").tag(SnifferModeKind.monitorFixed)
                }
                .disabled(sniffer.status.isCapturing)
                if sniffer.selectedModeKind == .monitorFixed {
                    Picker("Channel", selection: $sniffer.fixedChannel) {
                        ForEach(PacketSnifferStore.supportedChannels, id: \.self) { Text("\($0)").tag($0) }
                    }
                    .disabled(sniffer.status.isCapturing)
                }
            }
            Button("Record only what matches the filter") {
                sniffer.bpfFilterText = sniffer.displayFilter
                sniffer.displayFilter = ""
            }
            .disabled(sniffer.displayFilter.isEmpty || sniffer.status.isCapturing)
            if !sniffer.bpfFilterText.isEmpty {
                Button("Stop limiting to “\(sniffer.bpfFilterText)”") { sniffer.bpfFilterText = "" }.disabled(sniffer.status.isCapturing)
            }
        }
        .buttonStyle(.text)
        .menuLikeButton()
    }

    // MARK: One packet

    private func packet(_ row: SnifferPacketRow, width: CGFloat) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.section) {
                if let conversation {
                    ConversationPanel(stream: conversation).transition(.appear)
                } else {
                    Group {
                        PacketPanel(row: row, isReceived: nil)
                        if case .tcp? = row.decoded.transport { conversationButton(row) }
                        else if case .udp? = row.decoded.transport { conversationButton(row) }
                    }
                    // The next packet fades in like the first one did.
                    .id(row.number)
                    .transition(.appear)
                }
            }
            .animation(Theme.enter, value: [Int(truncatingIfNeeded: row.number), conversation == nil ? 0 : 1])
            .pageMargins(width: width)
            .padding(.top, ExplorerView.titleTop)
            .padding(.bottom, Theme.section)
        }
        .softEdges()
        .overlay(alignment: .topLeading) { BackButton(action: back) }
    }

    private func conversationButton(_ row: SnifferPacketRow) -> some View {
        Button("Read the whole conversation") {
            Task {
                let found = await sniffer.conversation(of: row)
                if opened == row.number { conversation = found }
            }
        }
        .buttonStyle(.quiet)
    }

    private func back() {
        withAnimation(Theme.fast) {
            if conversation != nil { conversation = nil } else { opened = nil }
        }
    }

    private func handle(_ key: KeyCatcher.Key) -> Bool {
        switch key {
        case .back:
            guard opened != nil else { return false }
            back()
            return true
        case .up, .down:
            guard let opened, conversation == nil, let index = sniffer.filteredRows.firstIndex(where: { $0.number == opened }) else { return false }
            let next = index + (key == .up ? -1 : 1)
            if sniffer.filteredRows.indices.contains(next) { self.opened = sniffer.filteredRows[next].number }
            return true
        case .left, .right, .open: return false
        }
    }

    // MARK: Files

    private static let pcap = UTType(filenameExtension: "pcap") ?? .data

    private func openCapture() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [Self.pcap]
        if panel.runModal() == .OK, let url = panel.url { sniffer.importPCAP(from: url) }
    }

    private func save(filteredOnly: Bool) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [Self.pcap]
        panel.nameFieldStringValue = "Packets \(Date().formatted(.iso8601.year().month().day())).pcap"
        if panel.runModal() == .OK, let url = panel.url { sniffer.exportPCAP(filteredOnly: filteredOnly, to: url) }
    }
}

/// Both sides of one conversation, in order.
private struct ConversationPanel: View {
    let stream: ReassembledStream
    @State private var showsBytes = false

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.apart) {
            PanelTitle(text: "\(stream.clientEndpoint) and \(stream.serverEndpoint)")
            Text("\(PlainWords.count(stream.packetCount, "packet")), \(PlainWords.bytes(UInt64(stream.clientBytes))) sent, \(PlainWords.bytes(UInt64(stream.serverBytes))) received")
                .font(Theme.body)
                .foregroundStyle(Theme.muted)
            HStack(spacing: Theme.near) {
                CopyButton(title: "Copy") { stream.segments.map { "\(side($0)):\n\(content($0).text)" }.joined(separator: "\n\n") }
                Button(showsBytes ? "Show as text" : "Show as bytes") { showsBytes.toggle() }.renewed(on: showsBytes)
            }
            .buttonStyle(.quiet)
            if stream.segments.isEmpty {
                Text("These packets only opened and closed the connection. Nothing was said.").font(Theme.body).foregroundStyle(Theme.muted)
            }
            LazyVStack(alignment: .leading, spacing: Theme.apart) {
                ForEach(stream.segments) { segment in
                    VStack(alignment: .leading, spacing: Theme.tight) {
                        Text("\(side(segment)) \(PlainWords.bytes(UInt64(segment.data.count)))").font(Theme.name).foregroundStyle(Theme.text)
                        CodeBlock(content: content(segment)).renewed(on: showsBytes)
                    }
                }
            }
        }
    }

    private func side(_ segment: StreamSegment) -> String { segment.isClient ? "Sent" : "Received" }

    private func content(_ segment: StreamSegment) -> ReadableText {
        showsBytes ? ReadableText(bytes: segment.data) : ReadableText(conversation: segment.data)
    }
}

import IceKit
import SwiftUI

/// The sentence at the top is the filter. Typing turns it into a search.
struct HomeHeader: View {
    let store: IceStore
    @Bindable var explorer: Explorer
    var isFocused: FocusState<Bool>.Binding
    @State private var wantsSearch = false

    private var isSearching: Bool { wantsSearch || !explorer.search.isEmpty }

    var body: some View {
        let board = explorer.boards[0]
        HStack(alignment: .firstTextBaseline, spacing: Theme.apart) {
            ZStack(alignment: .leading) {
                // Always there and always focused, so the first letter typed is the first letter searched.
                TextField("", text: $explorer.search, prompt: isSearching ? Text("An app, a site or an address").foregroundStyle(Theme.muted) : nil)
                    .textFieldStyle(.plain)
                    .font(Theme.title)
                    .foregroundStyle(Theme.text)
                    .focused(isFocused)
                    .opacity(isSearching ? 1 : 0.011)
                    // The first letter typed shows at once, so nothing waits for the words to leave.
                    .animation(isSearching ? Theme.fast : nil, value: isSearching)
                    .allowsHitTesting(isSearching)
                    .accessibilityLabel("Search")
                if !isSearching {
                    HStack(alignment: .firstTextBaseline, spacing: Theme.apart) {
                        word(everything(board), count: board.total, filter: .all)
                        if board.flagged > 0 || explorer.filter == .flagged {
                            word("\(board.flagged) to look at", count: board.flagged, filter: .flagged).transition(.appear)
                        }
                        if board.new > 0 || explorer.filter == .new {
                            word("\(board.new) new", count: board.new, filter: .new).transition(.appear)
                        }
                    }
                    .settles(on: [board.total, board.flagged, board.new])
                    .transition(.appear)
                }
            }
            Spacer(minLength: Theme.apart)
            Group {
                if isSearching {
                    Text(explorer.search.isEmpty ? "" : PlainWords.count(board.matches, "match", plural: "matches"))
                        .font(Theme.body)
                        .foregroundStyle(Theme.muted)
                        .monospacedDigit()
                    Button("Clear") {
                        explorer.search = ""
                        wantsSearch = false
                    }
                    .buttonStyle(.text)
                } else {
                    Button("Search") {
                        wantsSearch = true
                        isFocused.wrappedValue = true
                    }
                    .buttonStyle(.text)
                    .keyboardShortcut("f", modifiers: .command)
                    .help("Or just start typing")
                    SpanMenu(store: store, board: board)
                }
            }
            .transition(.appear)
        }
        .frame(height: Theme.heading)
        .padding(.horizontal, Theme.margin)
        .offset(y: ExplorerView.headTop)
        .onChange(of: isFocused.wrappedValue) { if !isFocused.wrappedValue { wantsSearch = false } }
        .onChange(of: explorer.search) { if explorer.search.isEmpty { wantsSearch = false } }
    }

    private func everything(_ board: LineBoard) -> String {
        let apps = PlainWords.count(board.total, "app")
        return explorer.span == .now && explorer.mark == nil ? "\(apps) online" : apps
    }

    private func word(_ text: String, count: Int, filter: LineBoard.Filter) -> some View {
        let isCurrent = explorer.filter == filter
        return Button(text) { explorer.show(filter: filter) }
            .buttonStyle(TextButtonStyle(font: Theme.title, isCurrent: isCurrent))
            .monospacedDigit()
            .fixedSize()
            .rolls(count)
            .accessibilityAddTraits(isCurrent ? .isSelected : [])
    }
}

private struct SpanMenu: View {
    let store: IceStore
    let board: LineBoard

    private var explorer: Explorer { store.explorer }

    var body: some View {
        Menu {
            Picker("Show", selection: Binding(get: { explorer.mark == nil && explorer.since == nil ? explorer.span : nil }, set: { if let span = $0 { explorer.show(span: span) } })) {
                ForEach(Explorer.Span.allCases) { Text($0.label).tag(Explorer.Span?.some($0)) }
            }
            .pickerStyle(.inline)
            .labelsHidden()
            Section {
                ForEach(store.savedSnapshots) { mark in
                    Button("New since \(mark.name)") { explorer.show(since: mark) }
                }
                Button("Mark this moment") {
                    let name = Date().formatted(.dateTime.day().month(.wide).hour().minute())
                    store.saveForensicSnapshot(name: name)
                    explorer.say("Marked. Choose it here later to see what’s new since.") { store.deleteForensicSnapshot(name: name) }
                }
                if !store.savedSnapshots.isEmpty {
                    Menu("Forget a mark") {
                        ForEach(store.savedSnapshots) { mark in Button(mark.name) { store.deleteForensicSnapshot(name: mark.name) } }
                    }
                }
            }
        } label: {
            Text(label)
        }
        .buttonStyle(.text)
        .menuLikeButton()
        .help("How far back to look")
    }

    /// If the record doesn't reach that far, it says from when it does.
    private var label: String {
        let isRecorded = explorer.since != nil || explorer.mark == nil && explorer.span != .now
        // Until the record was read, these are still the lines from before.
        guard isRecorded, !explorer.isLoading, !board.lines.isEmpty else { return explorer.spanLabel }
        let start = explorer.since ?? board.span.upperBound.addingTimeInterval(-explorer.span.length)
        let isShort = board.span.lowerBound.timeIntervalSince(start) > board.span.upperBound.timeIntervalSince(start) / 20
        return isShort ? "Since \(PlainWords.start(board.span.lowerBound))" : explorer.spanLabel
    }
}

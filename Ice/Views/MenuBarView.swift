import AppKit
import IceKit
import SwiftUI

/// The first few lines of the window, one click away.
struct MenuBarView: View {
    @Bindable var store: IceStore
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings
    @Environment(\.dismiss) private var dismiss

    /// Where the icons start, so everything shares one edge.
    fileprivate static let margin = Theme.near + Theme.tight

    var body: some View {
        let board = store.explorer.recent
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.apart) {
                Text(store.isCapturePaused ? "Paused" : "\(PlainWords.count(board.total, "app")) online")
                    .font(Theme.name)
                    .foregroundStyle(Theme.text)
                    .rolls(board.total)
                // What the exclamation mark stands for. Some of it can be older than the lines below.
                if board.flagged > 0 {
                    Button("\(board.flagged) to look at") {
                        openMain()
                        store.explorer.goHome(filter: .flagged)
                    }
                    .buttonStyle(.text)
                    .rolls(board.flagged)
                    .transition(.appear)
                }
            }
            .settles(on: board.flagged > 0)
            .padding(.horizontal, Self.margin)
            .padding(.vertical, Theme.near)
            VStack(alignment: .leading, spacing: 0) {
                ForEach(board.lines.prefix(5)) { line in
                    MenuLine(line: line, axis: board.axis) {
                        openMain()
                        store.explorer.openRecent(line)
                    }
                    .transition(.appear)
                }
            }
            .highlighted()
            HStack {
                Text("Mode").font(Theme.body).foregroundStyle(Theme.muted)
                Spacer()
                Picker("Mode", selection: $store.firewallMode) {
                    ForEach(FirewallMode.allCases, id: \.self) { Text($0.words).tag($0) }
                }
                .labelsHidden()
                .fixedSize()
            }
            .padding(.horizontal, Self.margin)
            .padding(.top, Theme.apart)
            Toggle(isOn: $store.showsMenuBarRate) {
                Text("Speed in the menu bar").font(Theme.body).foregroundStyle(Theme.muted).frame(maxWidth: .infinity, alignment: .leading)
            }
            .toggleStyle(.switch)
            .controlSize(.mini)
            .frame(height: Theme.control)
            .padding(.horizontal, Self.margin)
            // Found by itself, it would otherwise wait in Settings until somebody happens to look there.
            if let newer = store.updateManager.newer {
                Button("Ice \(newer.version) is available") {
                    store.settingsTab = .general
                    goToSettings()
                }
                .buttonStyle(.text)
                .frame(height: Theme.control)
                .padding(.horizontal, Self.margin)
                .transition(.appear)
            }
            VStack(alignment: .leading, spacing: Theme.near) {
                HStack(spacing: Theme.apart) {
                    Button("Open Ice", action: openMain)
                    Button(store.isCapturePaused ? "Resume" : "Pause") { store.isCapturePaused.toggle() }
                    Button("Settings", action: goToSettings)
                }
                HStack(spacing: Theme.apart) {
                    Menu("Send feedback") {
                        Button("On GitHub") { leave(for: Feedback.openIssue) }
                        Button("By email") { leave(for: Feedback.writeEmail) }
                    }
                    .menuStyle(.button)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    Spacer()
                    Button("Quit") { NSApp.terminate(nil) }
                }
            }
            .buttonStyle(.text)
            .padding(.horizontal, Self.margin)
            .padding(.vertical, Theme.near)
        }
        .settles(on: board.lines.prefix(5).map(\.id))
        .settles(on: store.updateManager.newer)
        .padding(.vertical, Theme.tight)
        .frame(width: Theme.menu)
        .onAppear { store.setMenuBarPopoverOpen(true) }
        .onDisappear { store.setMenuBarPopoverOpen(false) }
    }

    // macOS leaves the menu open, on top of the window that was asked for.
    private func openMain() {
        dismiss()
        NSApp.activate()
        openWindow(id: IceStore.mainWindow)
    }

    private func goToSettings() {
        dismiss()
        NSApp.activate()
        openSettings()
    }

    private func leave(for feedback: () -> Void) {
        dismiss()
        feedback()
    }
}

private struct MenuLine: View {
    let line: LineBoard.Line
    let axis: BarAxis
    let action: () -> Void

    /// Half of the list's, in a menu that is a third as wide. The amount has room for “999 bytes”, the longest there is.
    private static let nameWidth: CGFloat = 112, amountWidth: CGFloat = 56

    var body: some View {
        // The same five minutes as the amount beside it, three bars drawn as one.
        let joined = LineBar.joined(line.bars, on: axis, by: 3)
        Button(action: action) {
            HStack(spacing: Theme.near) {
                AppMark(app: line.app, size: Theme.smallIcon)
                Text(line.app.name).font(Theme.body).foregroundStyle(nameColor).lineLimit(1).frame(width: Self.nameWidth, alignment: .leading)
                Trail(bars: joined.bars, axis: joined.axis, reach: 9)
                Text(PlainWords.bytes(line.bytes)).font(Theme.small).monospacedDigit().foregroundStyle(Theme.muted).lineLimit(1).frame(width: Self.amountWidth, alignment: .trailing)
            }
            .frame(height: Theme.control)
        }
        .buttonStyle(.row)
        .padding(.horizontal, MenuBarView.margin)
        .accessibilityLabel([line.app.name, PlainWords.bytes(line.bytes), line.flag.map { PlainWords.reason($0.kind) }].compactMap(\.self).joined(separator: ", "))
        .help(line.flag.map { PlainWords.reason($0.kind) } ?? "")
    }

    /// The one to look at stands out here too.
    private var nameColor: Color {
        guard let flag = line.flag else { return Theme.text }
        return flag.severity == .critical ? Theme.danger : Theme.attention
    }
}

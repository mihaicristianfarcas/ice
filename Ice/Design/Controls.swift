import AppKit
import IceKit
import SwiftUI

// MARK: Buttons

/// The one button for actions on a page.
struct QuietButtonStyle: ButtonStyle {
    var isStrong = false
    @Environment(\.isEnabled) private var isEnabled
    @State private var isHovered = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(Theme.name)
            .foregroundStyle(isStrong ? Theme.page : Theme.text)
            .lineLimit(1)
            .padding(.horizontal, Theme.near)
            .frame(height: Theme.control)
            .background(fill, in: .rect(cornerRadius: Theme.corner, style: .continuous))
            .contentShape(.rect)
            .modifier(Pressable(isPressed: configuration.isPressed, isEnabled: isEnabled))
            .onHover { isHovered = $0 }
            .animation(Theme.fast, value: isHovered)
    }

    private var fill: Color {
        if isStrong { return Theme.text.opacity(isHovered ? Theme.faded : 1) }
        return isHovered ? Theme.raised : Theme.surface
    }
}

/// Words that act, where a filled button would be too loud.
struct TextButtonStyle: ButtonStyle {
    var font = Theme.name
    /// The one chosen among several.
    var isCurrent = false
    @Environment(\.isEnabled) private var isEnabled
    @State private var isHovered = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(font)
            .foregroundStyle(isCurrent || isHovered ? Theme.text : Theme.muted)
            .lineLimit(1)
            // Words are a small target, so it reaches a little past them.
            .contentShape(Rectangle().inset(by: -Theme.tight))
            .modifier(Pressable(isPressed: configuration.isPressed, isEnabled: isEnabled))
            .onHover { isHovered = $0 }
            .animation(Theme.fast, value: isHovered)
    }
}

/// How every button gives way under a press, and how it looks while it can't be used.
private struct Pressable: ViewModifier {
    let isPressed: Bool
    let isEnabled: Bool
    @Environment(\.accessibilityReduceMotion) private var reducesMotion

    func body(content: Content) -> some View {
        content
            .scaleEffect(isPressed && !reducesMotion ? Theme.pressScale : 1)
            .opacity(!isEnabled ? Theme.disabled : isPressed && reducesMotion ? Theme.faded : 1)
            .animation(Theme.fast, value: isPressed)
    }
}

/// A row that opens, in a list that is `highlighted()`. The highlight reaches past the words, which stay on the page's edge.
struct RowButtonStyle: ButtonStyle {
    /// The arrow keys are on it. One step stronger than the pointer, because Return opens this one.
    var isSelected = false
    /// What stood here is on its way, and `TravellingGround` has the highlight.
    var isEmpty = false
    /// The pointer came or left.
    var point: (Bool) -> Void = { _ in }
    @Environment(Highlight.self) private var highlight: Highlight?
    @State private var id = UUID()

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .padding(.horizontal, Theme.near)
            .contentShape(.rect)
            .onGeometryChange(for: CGRect.self) { $0.frame(in: .named(Highlight.space)) } action: { highlight?.place(id, $0) }
            .padding(.horizontal, -Theme.near)
            // Every move, because after an arrow key the pointer may already be on the row it then moves on.
            .onContinuousHover { phase in
                if case .active = phase {
                    guard !Highlight.isPointerResting else { return }
                    highlight?.point(id, true)
                    point(true)
                } else {
                    highlight?.point(id, false)
                    point(false)
                }
            }
            .onChange(of: isEmpty, initial: true) { highlight?.lift(id, isEmpty) }
            .onChange(of: isSelected, initial: true) { highlight?.choose(id, isSelected) }
            .onChange(of: configuration.isPressed) { highlight?.press(id, configuration.isPressed) }
            .onDisappear { highlight?.forget(id) }
    }
}

/// What a row stands on while it travels between its list and the top of its page: the page itself, so that it never runs
/// across the names of rows it passes, and the highlight, which leaves the list and comes home with it.
struct TravellingGround: View {
    /// From 1 in the list to 0 on the page.
    let highlight: Double
    /// One of several lines of an app begins after the curves that lead there. The others keep theirs until they have faded.
    var inset: CGFloat = 0

    var body: some View {
        ZStack {
            Theme.page
            RoundedRectangle(cornerRadius: Theme.corner, style: .continuous).fill(Theme.raised).opacity(highlight)
        }
        .padding(.leading, inset)
    }
}

/// Moves a line and takes its clicks along. A plain offset is at its end for the pointer as soon as it starts to move.
struct Travelling: ViewModifier, Animatable {
    var y: CGFloat

    nonisolated var animatableData: CGFloat {
        get { y }
        set { y = newValue }
    }

    func body(content: Content) -> some View { content.offset(y: y) }
}

/// Lies over a line on its way back to its list. Pressed, the line turns around.
///
/// It acts on the press, because the line has moved away from under the pointer until the button comes up again. A button,
/// because a gesture on a line that moves never got the press.
struct TurnAround: View {
    let action: () -> Void

    var body: some View {
        Button(action: action) { Color.clear.contentShape(.rect) }
            .buttonStyle(PressStyle(action: action))
            .accessibilityHidden(true)
    }

    private struct PressStyle: ButtonStyle {
        let action: () -> Void

        func makeBody(configuration: Configuration) -> some View {
            configuration.label.onChange(of: configuration.isPressed) { _, isPressed in
                if isPressed { action() }
            }
        }
    }
}

extension ButtonStyle where Self == QuietButtonStyle {
    static var quiet: QuietButtonStyle { QuietButtonStyle() }
    static var strong: QuietButtonStyle { QuietButtonStyle(isStrong: true) }
}

extension ButtonStyle where Self == TextButtonStyle {
    static var text: TextButtonStyle { TextButtonStyle() }
}

extension ButtonStyle where Self == RowButtonStyle {
    static var row: RowButtonStyle { RowButtonStyle() }
}

extension View {
    /// A menu that looks like the buttons beside it.
    func menuLikeButton() -> some View {
        menuStyle(.button).menuIndicator(.hidden).fixedSize()
    }
}

/// In the middle of the left margin, level with the heading of what it closes.
struct BackButton: View {
    var isShown = true
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "chevron.left")
                .frame(width: Theme.heading, height: Theme.heading)
        }
        .buttonStyle(.text)
        .help("Back (Esc)")
        .accessibilityLabel("Back")
        .offset(x: (Theme.margin - Theme.heading) / 2, y: ExplorerView.headTop)
        .opacity(isShown ? 1 : 0)
        .animation(Theme.fast, value: isShown)
        .allowsHitTesting(isShown)
        .accessibilityHidden(!isShown)
    }
}

/// Copies, and says so where it was pressed. Both words have their room from the start, so nothing beside it moves.
struct CopyButton: View {
    let title: String
    var alignment = Alignment.center
    let text: () -> String
    @State private var copies = 0
    @State private var hasCopied = false

    var body: some View {
        Button {
            NSPasteboard.copy(text())
            hasCopied = true
            copies += 1
            AccessibilityNotification.Announcement("Copied").post()
        } label: {
            ZStack(alignment: alignment) {
                Text(title).opacity(hasCopied ? 0 : 1).animation(hasCopied ? nil : Theme.fast, value: hasCopied)
                Text("Copied").opacity(hasCopied ? 1 : 0).animation(hasCopied ? Theme.fast : nil, value: hasCopied)
            }
        }
        .accessibilityLabel(title)
        .task(id: copies) {
            guard hasCopied else { return }
            try? await Task.sleep(for: .seconds(2))
            if !Task.isCancelled { hasCopied = false }
        }
    }
}

extension NSPasteboard {
    static func copy(_ text: String) {
        general.clearContents()
        general.setString(text, forType: .string)
    }
}

/// Opens the reader's browser or mail app, with the versions of Ice and macOS filled in.
enum Feedback {
    private static let links = FeedbackLinks(
        version: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "",
        build: Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "",
        macOS: ProcessInfo.processInfo.operatingSystemVersion
    )

    static func openIssue() { NSWorkspace.shared.open(links.issue) }
    static func writeEmail() { NSWorkspace.shared.open(links.message) }
}

// MARK: Marks

/// A stop on a line, with a gap around it. The current one is larger.
struct StopMark: View {
    let color: Color
    let isCurrent: Bool
    /// Its middle, and how long the line is: a mark never reaches past its ends.
    let x: CGFloat
    let y: CGFloat
    let width: CGFloat
    /// How much of it has arrived.
    var share: CGFloat = 1

    var body: some View {
        let size = (isCurrent ? Theme.chosenMark : Theme.mark) * share, radius = size / 2
        Circle()
            .fill(color)
            .frame(width: size, height: size)
            .padding(Theme.markGap)
            .background(Theme.page, in: .circle)
            .offset(x: min(max(x, radius), width - radius) - radius - Theme.markGap, y: y - radius - Theme.markGap)
            .accessibilityHidden(true)
    }
}

/// An app's icon, or the apple for macOS itself.
struct AppMark: View {
    let app: AppParty
    var size = Theme.icon

    var body: some View {
        if app.id == AppParty.macOS.id {
            SymbolMark(name: "apple.logo", size: size)
        } else {
            Image(nsImage: AppIconCache.shared.icon(forExecutablePath: app.path)).resizable()
                .frame(width: size, height: size)
                .accessibilityHidden(true)
        }
    }
}

/// A symbol where an app would have its icon.
struct SymbolMark: View {
    let name: String
    var size = Theme.icon

    var body: some View {
        Image(systemName: name)
            .font(.system(size: size * 0.7))
            .foregroundStyle(Theme.muted)
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

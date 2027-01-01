import AppKit
import QuartzCore
import SwiftUI

/// Every size, colour and duration in the app. If a view needs a value that isn't here, it uses the nearest one.
nonisolated enum Theme {
    // MARK: Colour

    static let page = dynamic(light: 0xF7F8F9, dark: 0x14171A)
    /// Buttons at rest, the row under the pointer, boxes of code.
    static let surface = dynamic(light: 0xEAEDEF, dark: 0x21262B)
    /// The next step up: buttons under the pointer, the row the arrow keys are on, messages above the page.
    static let raised = dynamic(light: 0xDDE2E6, dark: 0x2E343A)
    static let text = dynamic(light: 0x15181C, dark: 0xEEF1F4)
    static let muted = dynamic(light: 0x5D646D, dark: 0x9AA3AC, strongLight: 0x3F464D, strongDark: 0xC6CDD4)
    /// Lines and marks only, never words.
    static let faint = dynamic(light: 0xB4BBC2, dark: 0x4C545C, strongLight: 0x7A828A, strongDark: 0x868E96)

    /// Chosen or current.
    static let accent = dynamic(light: 0x0966AF, dark: 0x5BB8FF)
    /// Worth a look.
    static let attention = dynamic(light: 0x945400, dark: 0xF0A63C)
    /// Blocked or harmful.
    static let danger = dynamic(light: 0xBD2923, dark: 0xFF7A72)

    // MARK: Type

    static let title = Font.system(size: 22, weight: .medium)
    /// Between the lines of a title, whether it is one text or made of words that can be clicked.
    static let titleLeading: CGFloat = 6
    static let body = Font.system(size: 13)
    static let name = Font.system(size: 13, weight: .medium)
    static let small = Font.system(size: 11)
    static let code = Font.system(size: codeSize, design: .monospaced)
    /// The same, for AppKit's text view.
    static var codeFont: NSFont { .monospacedSystemFont(ofSize: codeSize, weight: .regular) }
    private static let codeSize: CGFloat = 12

    // MARK: Space

    /// A name and its detail.
    static let tight: CGFloat = 4
    /// Things that belong together.
    static let near: CGFloat = 12
    /// Groups on one page.
    static let apart: CGFloat = 20
    /// Parts of a page.
    static let section: CGFloat = 40
    /// The page's side margins. The back button lives in the left one.
    static let margin: CGFloat = 56

    static let corner: CGFloat = 8
    static let panelCorner: CGFloat = 14

    // MARK: Size

    /// Buttons, and rows of a short list.
    static let control: CGFloat = 28
    /// The line at the top of a page: its words, its back button, the names at both ends.
    static let heading: CGFloat = 32
    static let icon: CGFloat = 24
    static let smallIcon: CGFloat = 16
    /// A dot that marks something: a finding, or a stop on a line. The chosen one is larger.
    static let mark: CGFloat = 8
    static let chosenMark: CGFloat = 12
    /// The page around a mark, which keeps it separate from its line without a border.
    static let markGap: CGFloat = 2
    /// The first columns of a row in a list: a time, a direction, a method.
    static let cell: CGFloat = 64
    /// A line to type a site, an address or a port in.
    static let field: CGFloat = 240
    /// The widest anything to read gets.
    static let column: CGFloat = 760
    /// The widest running text gets.
    static let measure: CGFloat = 520

    // MARK: Windows

    static let window = CGSize(width: 1_120, height: 700)
    static let smallestWindow = CGSize(width: 820, height: 520)
    @MainActor static var settings: CGSize {
        #if ICE_DEV
        // To look at all of a page at once.
        let tall = UserDefaults.standard.double(forKey: "settings-height")
        if tall > 0 { return CGSize(width: 600, height: tall) }
        #endif
        return CGSize(width: 600, height: 560)
    }
    /// What comes down over the settings.
    static let sheet: CGFloat = 460
    /// A question at the bottom of the window.
    static let question: CGFloat = 420
    static let menu: CGFloat = 320

    // MARK: Motion

    /// How far a button gives way under a press.
    static let pressScale: CGFloat = 0.97
    /// The strong button under the pointer, and a press for those who prefer less motion.
    static let faded = 0.85
    static let disabled = 0.45
    /// Hover, press, and things that step aside.
    static let fast = Animation.easeOut(duration: fastSeconds)
    static let fastSeconds = 0.15
    /// Something new to read.
    static let enter = Animation.smooth(duration: enterSeconds)
    static let enterSeconds = 0.24
    /// A highlight going on to the next row, or a mark to the next stop. It is nearly there at once and then slows down, so it
    /// keeps up with a pointer.
    static let follow = Animation.timingCurve(0.23, 1, 0.32, 1, duration: enterSeconds)
    /// The same for what the system animates by itself. Everything that changes every second has to go that way: for its
    /// own animations SwiftUI works out every frame in this process, up to 120 a second.
    static var enterCurve: CAMediaTimingFunction { CAMediaTimingFunction(controlPoints: 0.23, 1, 0.32, 1) }
    static let frameRate = CAFrameRateRange(minimum: 30, maximum: 60, preferred: 60)
    /// For bars that drift with the clock. They move a few pixels in a second, so more would cost and not show.
    static let driftRate = CAFrameRateRange(minimum: 10, maximum: 30, preferred: 15)
    /// The same, once what was there before has stepped aside. Two things to read never cross-fade on one spot.
    static let enterAfter = enter.delay(0.12)
    /// A line travelling. No bounce, and it can be turned around at any point.
    static let move = Animation.smooth(duration: 0.38)

    /// Fades only, nothing travels.
    @MainActor static var reducesMotion: Bool {
        #if ICE_DEV
        if UserDefaults.standard.bool(forKey: "reduce-motion") { return true }
        #endif
        return NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
    }

    private static func dynamic(light: UInt32, dark: UInt32, strongLight: UInt32? = nil, strongDark: UInt32? = nil) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let match = appearance.bestMatch(from: [.aqua, .darkAqua, .accessibilityHighContrastAqua, .accessibilityHighContrastDarkAqua])
            let value = switch match {
            case .darkAqua: dark
            case .accessibilityHighContrastAqua: strongLight ?? light
            case .accessibilityHighContrastDarkAqua: strongDark ?? dark
            default: light
            }
            return NSColor(
                srgbRed: CGFloat(value >> 16 & 0xFF) / 255, green: CGFloat(value >> 8 & 0xFF) / 255, blue: CGFloat(value & 0xFF) / 255, alpha: 1
            )
        })
    }
}

extension View {
    /// The one shadow, under what floats above a page.
    func floating() -> some View { shadow(color: .black.opacity(0.18), radius: 24, y: 8) }
}

// MARK: Change

extension AnyTransition {
    /// Something new fades in. What it replaces is gone at once, so two things to read never stand on one spot.
    static var appear: AnyTransition { appear(Theme.enter) }
    /// Not `.identity` for what leaves: with that it stood there in full until the new words had faded in.
    static func appear(_ animation: Animation) -> AnyTransition {
        .asymmetric(insertion: .opacity.animation(animation), removal: gone)
    }
    /// The same for the next one in a row, which comes from the side it lies on.
    static func appear(from side: CGFloat) -> AnyTransition {
        .asymmetric(insertion: .opacity.combined(with: .offset(x: side)).animation(Theme.enter), removal: gone)
    }
    private static var gone: AnyTransition { .opacity.animation(.linear(duration: 0.001)) }
}

/// For what changes now and then. What changes every second stays still, or is drawn by `MovingBars`.
extension View {
    /// When `value` changes, what stays glides to its new place, to make room for what comes with `.appear`.
    func settles(on value: some Equatable) -> some View { animation(Theme.reducesMotion ? nil : Theme.enter, value: value) }

    /// Words that are replaced by others when `value` changes.
    func renewed(on value: some Hashable) -> some View {
        ZStack { id(value).transition(.appear) }.animation(Theme.enter, value: value)
    }

    /// The digits of a count roll to the next one. Eight of them doing that every second take 40% of a core.
    func rolls(_ count: Int) -> some View {
        contentTransition(Theme.reducesMotion ? .opacity : .numericText(value: Double(count))).animation(Theme.enter, value: count)
    }
}

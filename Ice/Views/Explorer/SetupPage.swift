import IceKit
import SwiftUI

/// The first page anybody sees. Setting Ice up is drawn as Ice draws a connection: one line with its stops, and one sentence
/// about where it is.
struct SetupPage: View {
    let store: IceStore
    let width: CGFloat

    private var setup: Setup { store.setup }

    var body: some View {
        let stage = setup.stage, words = SetupWords(stage, problem: setup.problem)
        ZStack(alignment: .topLeading) {
            SetupLine(stage: stage, width: width)
                .offset(x: Theme.margin, y: ExplorerView.headTop)
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.apart) {
                    VStack(alignment: .leading, spacing: Theme.near) {
                        Text(words.title)
                            .font(Theme.title)
                            .lineSpacing(Theme.titleLeading)
                            .foregroundStyle(Theme.text)
                            .frame(maxWidth: Theme.column, alignment: .leading)
                            .accessibilityAddTraits(.isHeader)
                        if let detail = words.detail {
                            Text(detail)
                                .font(Theme.body)
                                .lineSpacing(Theme.tight)
                                .foregroundStyle(Theme.muted)
                                .frame(maxWidth: Theme.measure, alignment: .leading)
                        }
                    }
                    if stage == .done { SetupChoices(setup: setup) }
                    actions(stage)
                }
                .fixedSize(horizontal: false, vertical: true)
                .renewed(on: stage)
                .pageMargins(width: width)
                .padding(.vertical, Theme.section)
            }
            .softEdges()
            .padding(.top, ExplorerView.headTop + LineGeometry.traceHeight)
        }
        .onChange(of: stage) { AccessibilityNotification.Announcement(words.title).post() }
        .task(id: stage) { await setup.waitForAnswer() }
    }

    private func actions(_ stage: SetupStage) -> some View {
        HStack(spacing: Theme.near) {
            Group {
                switch stage {
                case .move: Button("Show in Finder") { setup.showInFinder() }
                case .start: Button("Turn on") { setup.turnOn() }
                case .approve: Button("Open System Settings") { setup.openSystemSettings() }
                case .refused: Button("Ask again") { setup.turnOn() }
                case .failed, .unreachable, .notFiltering: Button("Try again") { setup.turnOn() }
                case .done: Button("Done") { withAnimation(Theme.enter) { setup.finish { store.explorer.say($0) } } }
                case .turningOn, .allow, .connecting, .restart: EmptyView()
                }
            }
            .buttonStyle(.strong)
            .keyboardShortcut(.defaultAction)
            if stage != .done {
                Button("Not now") { withAnimation(Theme.enter) { setup.leave() } }.buttonStyle(.quiet)
            }
        }
    }
}

private struct SetupWords {
    let title: String
    var detail: String?

    init(_ stage: SetupStage, problem: String?) {
        (title, detail) = switch stage {
        case .move:
            ("Ice has to be in your Applications folder first.", "macOS only lets it watch from there. Drag it over, then open it again.")
        case .start:
            ("See which apps go online, where they go, and how much they send.",
             "macOS asks you twice whether Ice may watch your network. Ice blocks nothing until you tell it to, and what it records stays on this Mac.")
        case .turningOn:
            ("macOS is getting Ice’s extension ready.", nil)
        case .approve:
            ("Turn Ice on in System Settings.",
             "The switch is under General, Login Items & Extensions, Network Extensions. macOS may ask for your password. Ice goes on by itself after that.")
        case .restart:
            ("Restart this Mac to finish.", "macOS turns the extension on when it starts again.")
        case .failed:
            ("macOS didn’t turn the extension on.", problem)
        case .allow:
            ("Now allow Ice to filter network content.", "Choose Allow where macOS asks. It calls this filtering, but Ice only watches, and lets everything through until you tell it to block something.")
        case .refused:
            ("Without that, Ice can’t see connections.", "macOS calls this filtering, but Ice only watches, and lets everything through until you tell it to block something.")
        case .connecting:
            ("Ice is connecting to its extension.", nil)
        case .unreachable:
            ("The extension is on, but it doesn’t answer.", "Try again. If that doesn’t help, restart this Mac.")
        case .notFiltering:
            ("macOS doesn’t start Ice’s filter.", "Until it does, Ice misses connections and can’t block them. Try again. If that doesn’t help, restart this Mac.")
        case .done:
            ("Ice sees every connection now.", nil)
        }
    }
}

/// What is left to decide, both on unless the reader says otherwise.
private struct SetupChoices: View {
    @Bindable var setup: Setup

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.near) {
            choice("Open Ice when you log in", "So it’s in the menu bar after a restart too.", $setup.opensAtLogin)
            choice("Tell me when there’s something to look at", "macOS asks once more for this. You hear about the same thing at most once a day.", $setup.tellsWhatItFinds)
        }
    }

    private func choice(_ title: String, _ detail: String, _ isOn: Binding<Bool>) -> some View {
        Toggle(isOn: isOn) {
            VStack(alignment: .leading, spacing: Theme.tight) {
                Text(title).font(Theme.name).foregroundStyle(Theme.text)
                Text(detail).font(Theme.small).foregroundStyle(Theme.muted)
            }
            .padding(.leading, Theme.tight)
        }
        .toggleStyle(.checkbox)
    }
}

/// From Ice to everything on this Mac, as far as it has come.
private struct SetupLine: View {
    let stage: SetupStage
    let width: CGFloat

    private static let stops = SetupStage.Stop.allCases

    var body: some View {
        let next = stage.next, passed = next?.rawValue ?? Self.stops.count
        ZStack(alignment: .topLeading) {
            HStack(spacing: Theme.near) {
                Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: Theme.icon, height: Theme.icon)
                Text("Ice")
                Spacer()
                Text("Every connection")
            }
            .font(Theme.name)
            .foregroundStyle(Theme.text)
            .frame(height: Theme.heading)
            Rectangle().fill(Theme.faint)
                .frame(width: width, height: LineGeometry.thickness)
                .offset(y: LineGeometry.traceLine - LineGeometry.thickness / 2)
            // What is behind is drawn in full.
            Rectangle().fill(Theme.text)
                .frame(width: width, height: LineGeometry.thickness)
                .scaleEffect(x: CGFloat(max(0, min(passed, Self.stops.count - 1))) / CGFloat(Self.stops.count - 1), anchor: .leading)
                .offset(y: LineGeometry.traceLine - LineGeometry.thickness / 2)
            ForEach(Self.stops, id: \.self) { stop in
                mark(stop, isNext: stop == next, isPassed: stop.rawValue < passed)
                label(stop, isNext: stop == next, isPassed: stop.rawValue < passed)
            }
        }
        .frame(width: width, height: LineGeometry.traceHeight, alignment: .topLeading)
        .animation(Theme.reducesMotion ? nil : Theme.move, value: passed)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(next.map { "Step \($0.rawValue + 1) of \(Self.stops.count), \($0.words.toDo)" } ?? "All \(Self.stops.count) steps are done")
    }

    private func x(_ stop: SetupStage.Stop) -> CGFloat { width * CGFloat(stop.rawValue) / CGFloat(Self.stops.count - 1) }

    private func mark(_ stop: SetupStage.Stop, isNext: Bool, isPassed: Bool) -> some View {
        StopMark(color: isNext ? tone : isPassed ? Theme.text : Theme.faint, isCurrent: isNext, x: x(stop), y: LineGeometry.traceLine, width: width)
    }

    private var tone: Color {
        switch stage {
        case .failed: Theme.danger
        case .refused, .unreachable, .notFiltering: Theme.attention
        default: Theme.accent
        }
    }

    private func label(_ stop: SetupStage.Stop, isNext: Bool, isPassed: Bool) -> some View {
        let room = LineGeometry.stopWidth, isFirst = stop == Self.stops.first, isLast = stop == Self.stops.last
        let alignment: Alignment = isFirst ? .leading : isLast ? .trailing : .center
        return Text(isPassed ? stop.words.done : stop.words.toDo)
            .font(Theme.name)
            .foregroundStyle(isNext ? Theme.text : Theme.muted)
            .renewed(on: isPassed)
            .frame(width: room, alignment: alignment)
            .offset(x: isFirst ? 0 : isLast ? width - room : x(stop) - room / 2, y: LineGeometry.traceLabels)
    }
}

import AppKit
import IceKit
import SwiftUI
import UniformTypeIdentifiers

struct RuleSettings: View {
    @Bindable var store: IceStore
    @State private var isAddingRule = false
    @State private var isPasting = false
    @State private var isAdding = false
    @State private var message: String?

    var body: some View {
        Form {
            Section {
                Choice(options: FirewallMode.allCases, selection: $store.firewallMode, words: \.words) {
                    Explained("Mode", store.firewallMode.meaning, state: store.firewallMode.words)
                }
            }
            Section {
                if store.firewallPolicy.rules.isEmpty {
                    Text("None yet. The quickest way to make one is to drag across a line.").foregroundStyle(Theme.muted)
                } else {
                    List {
                        ForEach(store.firewallPolicy.rules) { rule in RuleRow(rule: rule, store: store).listRowInsets(.vertical, SettingRowStyle.inset) }
                            .onMove { store.moveFirewallRules(fromOffsets: $0, toOffset: $1) }
                    }
                }
            } header: {
                Text("Your rules")
            } footer: {
                HStack(spacing: Theme.near) {
                    if store.firewallPolicy.rules.count > 1 { Text("The first one that fits decides. Drag to change the order.").foregroundStyle(Theme.muted) }
                    Spacer()
                    Button("New rule…") { isAddingRule = true }
                }
            }
            Section {
                ForEach(ThreatListCategory.allCases) { category in
                    let count = ThreatIntelCatalog.domainCount(for: category, customDomains: store.firewallPolicy.customThreatDomains)
                    let action = Binding(get: { store.threatCategoryAction(for: category) }, set: { store.setThreatCategoryAction(category, action: $0) })
                    Choice(options: ThreatListAction.allCases, selection: action, words: \.words) {
                        Explained(category.words, PlainWords.count(count, "site"))
                    }
                }
            } header: {
                Text("Lists")
            } footer: {
                HStack(spacing: Theme.near) {
                    if isAdding { ProgressView().controlSize(.small) }
                    if let message { Text(message).foregroundStyle(Theme.muted).renewed(on: message).transition(.appear) }
                    Spacer()
                    Menu("Add to your list") {
                        Button("Paste sites…") { isPasting = true }
                        Button("From a file…", action: importFile)
                        Divider()
                        Button("Download StevenBlack’s hosts") { download("StevenBlack’s hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts") }
                        Button("Download Peter Lowe’s list") { download("Peter Lowe’s list", "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext") }
                        // HaGeZi's own mirror. The first address, on GitHub, is gone at times.
                        Button("Download HaGeZi Light") { download("HaGeZi Light", "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/light-onlydomains.txt") }
                        // In place of abuse.ch URLhaus, which nobody gets without an account since October 2026.
                        Button("Download HaGeZi’s harmful sites") { download("HaGeZi’s harmful sites", "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/tif.mini-onlydomains.txt") }
                        if !store.firewallPolicy.customThreatDomains.isEmpty {
                            Divider()
                            Button("Empty your list") { store.clearCustomThreatDomains() }
                        }
                    }
                    .fixedSize()
                    .disabled(isAdding)
                    .help("Ice only downloads a list when you ask")
                }
            }
        }
        .settles(on: store.firewallPolicy.rules.map(\.id))
        .settles(on: [message, isAdding ? "" : nil])
        .sheet(isPresented: $isAddingRule) { NewRuleSheet { store.addFirewallRule($0) } }
        .sheet(isPresented: $isPasting) { PasteSheet(add: add) }
    }

    private func add(_ text: String) {
        isAdding = true
        Task {
            await read(text)
            isAdding = false
        }
    }

    private func read(_ text: String) async {
        let count = await store.importCustomThreatDomains(fromText: text)
        message = count == 0 ? "No sites found in that." : "Added \(PlainWords.count(count, "site"))."
    }

    private func importFile() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.plainText, .data]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            add(try String(contentsOf: url, encoding: .utf8))
        } catch {
            message = "Couldn’t read \(url.lastPathComponent). \(error.localizedDescription)"
        }
    }

    private func download(_ name: String, _ address: String) {
        guard let url = URL(string: address) else { return }
        isAdding = true
        message = "Downloading \(name)"
        Task {
            do {
                let (data, response) = try await URLSession.shared.data(from: url)
                // Anything else is a page about an error, not a list.
                if (response as? HTTPURLResponse)?.statusCode == 200 {
                    await read(String(decoding: data, as: UTF8.self))
                } else {
                    message = "\(name) isn’t available right now."
                }
            } catch {
                message = "Couldn’t download \(name). \(error.localizedDescription)"
            }
            isAdding = false
        }
    }
}

private struct RuleRow: View {
    let rule: FirewallRule
    let store: IceStore

    var body: some View {
        LabeledContent {
            HStack(spacing: Theme.near) {
                Button("Remove") { store.deleteFirewallRule(id: rule.id) }
                Toggle("On", isOn: Binding(get: { rule.isEnabled }, set: { store.setFirewallRuleEnabled($0, id: rule.id) }))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    // The size a form gives the others. In a list it's larger.
                    .controlSize(.mini)
                    // It has no words, so the button's are the ones the name lines up with.
                    .alignmentGuide(.firstTextBaseline) { $0[.bottom] }
            }
        } label: {
            Group {
                if detail.isEmpty { Text(rule.name) } else { Explained(rule.name, detail) }
            }
            .foregroundStyle(rule.isEnabled && !rule.isExpired() ? AnyShapeStyle(.primary) : AnyShapeStyle(Theme.muted))
        }
    }

    private var detail: String {
        if rule.isExpired() { return "Over since \(PlainWords.clock(rule.expiresAt ?? .now, seconds: false))" }
        // Only what the name doesn't already say.
        let app = rule.bundleIdentifier ?? rule.executablePath.map { URL(filePath: $0).lastPathComponent }
        let says = [app, rule.codeSigning?.words, rule.domainPattern, rule.ipOrCIDR, rule.remotePort.map { "port \($0)" }]
            .compactMap(\.self).filter { !$0.isEmpty && !rule.name.localizedCaseInsensitiveContains($0) }
        let all = says + [rule.expiresAt.map { "until \(PlainWords.clock($0, seconds: false))" }].compactMap(\.self)
        // Ice's own words start with a capital. A site or an app stays as it is written.
        guard let first = all.first, first.hasPrefix("port ") || first.hasPrefix("until ") || first.hasPrefix("signed ") || first.hasPrefix("team ") else {
            return all.joined(separator: ", ")
        }
        return ([first.prefix(1).uppercased() + first.dropFirst()] + all.dropFirst()).joined(separator: ", ")
    }
}

private struct NewRuleSheet: View {
    let save: (FirewallRule) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var action = FirewallAction.block
    @State private var direction = RuleDirectionFilter.outbound
    private struct ChosenApp {
        let name: String
        let bundleID: String?
        let executablePath: String?
        let signing: CodeSigningInfo
    }

    @State private var app: ChosenApp?
    @State private var place = ""
    @State private var port = ""
    @State private var minutes = 0

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Choice("Do what", options: [FirewallAction.block, .allow, .alertOnly], selection: $action) { action in
                    switch action {
                    case .block: "Block"
                    case .allow: "Allow"
                    case .alertOnly: "Only point out"
                    }
                }
                LabeledContent("App") {
                    HStack(spacing: Theme.near) {
                        Text(app?.name ?? "Any app").foregroundStyle(Theme.muted)
                        Button(app == nil ? "Choose…" : "Clear") { if app == nil { chooseApp() } else { app = nil } }
                    }
                }
                Entry(title: "Site or address", text: $place, example: "*.example.com or 198.51.100.0/24")
                Entry(title: "Port", text: $port, example: "Any")
                Choice("Direction", options: RuleDirectionFilter.allCases, selection: $direction, words: \.label)
                Choice("For how long", options: [0, 15, 60, 1_440], selection: $minutes) { minutes in
                    switch minutes {
                    case 0: "Always"
                    case 60: "An hour"
                    case 1_440: "A day"
                    default: "\(minutes) minutes"
                    }
                }
            }
            .settingRows()
            // The form has a grey of its own, and would end in a line above the buttons.
            .scrollContentBackground(.hidden)
            .softEdges()
            HStack(spacing: Theme.near) {
                if let problem { Text(problem).font(Theme.body).foregroundStyle(Theme.attention).transition(.appear) }
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Add rule") {
                    save(rule)
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(isEmpty || problem != nil)
            }
            // The form ends with the same space below its box.
            .padding([.horizontal, .bottom], Theme.apart)
        }
        .frame(width: Theme.sheet)
    }

    private var target: String { place.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
    private var isEmpty: Bool { app == nil && target.isEmpty && port.isEmpty }
    private var isAddress: Bool { AnomalyDetector.isIPLiteral(String(target.split(separator: "/").first ?? "")) }
    private var problem: String? { !port.isEmpty && UInt16(port) == nil ? "A port is a number up to 65535." : nil }

    private var rule: FirewallRule {
        let verb = action == .block ? "Block" : action == .allow ? "Allow" : "Point out"
        let what = [app?.name, target.isEmpty ? nil : target, port.isEmpty ? nil : "port \(port)"].compactMap(\.self).joined(separator: ", ")
        var rule = FirewallRule(
            name: "\(verb) \(what)",
            action: action,
            direction: direction,
            domainPattern: target.isEmpty || isAddress ? nil : target,
            ipOrCIDR: isAddress ? target : nil,
            remotePort: UInt16(port),
            expiresAt: minutes == 0 ? nil : Date().addingTimeInterval(Double(minutes) * 60)
        )
        if let app { rule.concern(bundleID: app.bundleID, executablePath: app.executablePath, signing: app.signing) }
        return rule
    }

    private func chooseApp() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.application]
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        // Without either of them there is nothing to find it by, and the rule would be about every app.
        guard let bundle = Bundle(url: url), bundle.bundleIdentifier != nil, bundle.executablePath != nil else { return }
        app = ChosenApp(
            name: url.deletingPathExtension().lastPathComponent,
            bundleID: bundle.bundleIdentifier,
            executablePath: bundle.executablePath,
            signing: ProcessProvenance.signingInfo(forAppBundleAt: url)
        )
    }
}

private struct PasteSheet: View {
    let add: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""

    /// About twelve sites.
    private static let fieldHeight: CGFloat = 220

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.near) {
            Text("One site per line. Hosts files and AdGuard rules work too.").font(Theme.body)
            PasteField(text: $text).frame(height: Self.fieldHeight)
            HStack(spacing: Theme.near) {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Add") {
                    add(text)
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(Theme.apart)
        .frame(width: Theme.sheet)
    }
}

extension ThreatListCategory {
    var words: String {
        switch self {
        case .trackers: "Trackers"
        case .telemetry: "Usage reports"
        case .ads: "Ads"
        case .malicious: "Harmful sites"
        case .custom: "Your list"
        }
    }
}

extension ThreatListAction {
    var words: String {
        switch self {
        case .off: "Ignore"
        case .alertOnly: "Point out"
        case .block: "Block"
        }
    }
}

import AppKit
import Darwin
import Foundation
import IceKit
import OSLog

enum SettingsTab: Hashable { case general, rules, reading, notices }

/// Everything Ice knows and can do. What the reader is looking at lives in ``Explorer``.
///
/// Connections arrive in bursts, so they land in `live`, which no view observes. Views see them through the explorer, which
/// folds them into lines at most once a second.
@Observable
final class IceStore {
    private static let logger = Logger(subsystem: IceIdentifiers.appBundleID, category: "IceStore")

    // MARK: - State

    var settingsTab: SettingsTab = .general
    /// Somebody asked what’s new, which is further down than the window reaches.
    var isAskedForNews = false
    var isCapturePaused = false
    /// The dev copy can run on made-up traffic. The real app never does.
    private(set) var isShowingDemo = false
    private(set) var savedSnapshots: [ForensicSnapshot] = []
    private(set) var pendingPrompts: [PendingConnectionPrompt] = []
    private(set) var deepInspectPolicy = DeepInspectPolicy()
    private(set) var firewallPolicy = FirewallPolicy()
    private(set) var trustedBinaryPins: [String: TrustedBinaryPin] = [:]
    private(set) var alertMuteRules: [AlertMuteRule] = []
    @ObservationIgnored private var mutedRuleKeySet: Set<String> = []

    private(set) var hasSomethingToLookAt = false
    private(set) var menuBarRate = PlainWords.Rate.still
    /// The system draws every new number on every screen. Without it, Ice counts nothing for it either.
    var showsMenuBarRate = UserDefaults.standard.object(forKey: "ice_menu_bar_rate_enabled") as? Bool ?? true {
        didSet {
            guard showsMenuBarRate != oldValue else { return }
            UserDefaults.standard.set(showsMenuBarRate, forKey: "ice_menu_bar_rate_enabled")
            countAnew()
        }
    }

    var isDeepInspectEnabled: Bool {
        get { deepInspectPolicy.isEnabled }
        set { toggleGlobalDeepInspect(newValue) }
    }

    var isHTTP3FallbackEnabled: Bool {
        get { deepInspectPolicy.fallbackHTTP3 }
        set {
            deepInspectPolicy.fallbackHTTP3 = newValue
            persistAndSyncPolicy()
        }
    }

    var isQUICSNIInspectionEnabled: Bool {
        get { deepInspectPolicy.inspectQUICSNI }
        set {
            deepInspectPolicy.inspectQUICSNI = newValue
            persistAndSyncPolicy()
        }
    }

    var isVPNBypassAlertEnabled: Bool {
        get { deepInspectPolicy.alertOnVPNBypass }
        set {
            deepInspectPolicy.alertOnVPNBypass = newValue
            persistAndSyncPolicy()
            reanalyzeFlows()
        }
    }

    private(set) var isTelemetryExporterEnabled = false
    private(set) var telemetryExporterPort: UInt16 = 9464
    private(set) var telemetryExporterError: String?

    var firewallMode: FirewallMode {
        get { firewallPolicy.mode }
        set { setFirewallMode(newValue) }
    }

    // MARK: - Services

    let extensionCoordinator = ExtensionCoordinator()
    let caManager = LocalCAManager()
    let snifferStore = PacketSnifferStore()
    let notificationManager = AlertNotificationManager()
    let networkProfileMonitor = NetworkProfileMonitor()
    let systemIntegration = SystemIntegrationManager()
    let updateManager = UpdateManager()
    @ObservationIgnored private(set) lazy var setup = Setup(coordinator: extensionCoordinator, integration: systemIntegration, notifications: notificationManager)
    @ObservationIgnored private(set) lazy var removal = Removal(take: { [self] in await take($0) }, end: {
        Removal.sayGoodbye()
        // Not the usual way out: that one saves settings and windows, and would bring back what was just taken away.
        if !IceSharedContainer.isDevCopy { exit(0) }
    })
    @ObservationIgnored private(set) lazy var explorer = Explorer(store: self)

    @ObservationIgnored private let telemetryExporter = LocalTelemetryExporter()
    @ObservationIgnored private var telemetryStart: Task<Void, Never>?
    @ObservationIgnored private let fallbackMonitor = LocalFallbackMonitor()
    @ObservationIgnored private let beaconDetector = BeaconDetector()
    @ObservationIgnored private let dnsTunnelTracker = DNSTunnelTracker()
    @ObservationIgnored private var detectedBeacons: [UUID: BeaconDetection] = [:]
    @ObservationIgnored private var detectedDNSTunnels: [UUID: DNSTunnelFinding] = [:]
    @ObservationIgnored private var database: FlowDatabase?
    @ObservationIgnored private var live = LiveFlows()
    /// The ones in it that are worth a look. Going through all of them for every batch was half of the work with no
    /// window open.
    @ObservationIgnored private var warnings: Set<UUID> = []
    @ObservationIgnored private var baselines: [String: Set<String>] = [:]
    /// Addresses that came out of a lookup, the latest.
    @ObservationIgnored private var observedDNSIPs = RecentTable<String, Bool>(limit: 20_000)
    /// What ``SensitiveDataScanner`` found on connections that are still in memory.
    @ObservationIgnored private var leaks: [UUID: [SensitiveDataFinding]] = [:]
    @ObservationIgnored private var pendingBytesIn: UInt64 = 0
    @ObservationIgnored private var pendingBytesOut: UInt64 = 0
    @ObservationIgnored private var pendingPersistFlowIDs: Set<UUID> = []
    @ObservationIgnored private var pendingFTSFlowIDs: Set<UUID> = []
    /// Requests and pieces of traffic that aren't in the record yet.
    @ObservationIgnored private var pendingContents: Set<UUID> = []
    /// Bytes of it, and what was written since the record was last looked through for what is too much.
    @ObservationIgnored private var pendingWeight = 0
    @ObservationIgnored private var writtenWeight = 0
    /// Connections that had to leave the buffer before their last changes were written.
    @ObservationIgnored private var unwrittenFlows: [UUID: NetworkFlow] = [:]
    @ObservationIgnored private var unwrittenWeight = 0
    /// Goes up with every clearing, so that a write that began before it can't bring anything back.
    @ObservationIgnored private var clearings = 0
    @ObservationIgnored private var persistedWriteCount = 0
    @ObservationIgnored private var lastWrite = ContinuousClock.now
    @ObservationIgnored private var isMenuBarPopoverOpen = false
    @ObservationIgnored private var persistTask: Task<Void, Never>?
    @ObservationIgnored private var persistDue = ContinuousClock.now
    @ObservationIgnored private var beat: Task<Void, Never>?
    @ObservationIgnored private var beatPause = Duration.zero
    /// Wakes when the next question has run out of time.
    @ObservationIgnored private var promptTask: Task<Void, Never>?
    /// Bytes a second, since the last beat.
    @ObservationIgnored private var rates: (in: Double, out: Double) = (0, 0)
    @ObservationIgnored private var lastCount = ContinuousClock.now
    /// What moved since the menu bar last said how fast.
    @ObservationIgnored private var sinceMenuBar: (bytes: Double, seconds: Double) = (0, 0)
    @ObservationIgnored private var fallbackTask: Task<Void, Never>?
    /// The scan hasn't begun yet, in case the extension answers.
    @ObservationIgnored private var fallbackIsWaiting = false
    @ObservationIgnored private var terminationObserver: NSObjectProtocol?
    @ObservationIgnored private var visibilityObservers: [NSObjectProtocol] = []
    @ObservationIgnored private var started = false

    // MARK: - What the explorer reads

    /// The explorer folds these into lines, so it takes them as they are, once a second at most.
    var liveFlows: [NetworkFlow] { live.all }

    func liveFlow(_ id: UUID) -> NetworkFlow? { live[id] }
    var hasRecord: Bool { database != nil }

    /// The connections with what was said on them, which is only in the record once they are over for a while.
    func withContents(_ flows: [NetworkFlow]) async -> [NetworkFlow] {
        guard let database, flows.contains(where: \.isAbridged) else { return flows }
        return await database.withContents(flows)
    }

    /// Bytes of what was said on connections that stay in memory after they are over. The newest, for whoever opens them next.
    private static let contentRoom = 32 * 1024 * 1024

    /// About a day of a busy Mac, and around 60 MB on disk. Lookups that led to one of them come on top.
    static let keptConnections = 25_000

    /// What the record may take on disk. Only somebody who reads what is inside many connections gets there, and then the
    /// oldest go earlier.
    private static let mostRecorded: Int64 = 2 << 30

    /// What may wait to be written. Everything that was said since the last write is in memory, however much it is.
    private static let mostWaiting = 8 << 20

    /// The connections since `start`, and from when on they are all there, if some had to go already.
    func recordedFlows(from start: Date, to end: Date) async -> (flows: [NetworkFlow], keptSince: Date?) {
        guard let database else { return ([], nil) }
        var flows = (try? await database.queryFlows(from: start, to: end, limit: 2 * Self.keptConnections, contents: false)) ?? []
        // Open when Ice was last quit. Whatever became of it, it isn't this connection any more.
        for index in flows.indices where flows[index].state == .active && liveFlow(flows[index].id) == nil { flows[index].state = .closed }
        return (flows, await database.keptSince)
    }

    /// How much went where in each hour since `start`. Goes back further than the connections themselves.
    func recordedTotals(since start: Date) async -> [HourlyRollup] {
        guard let database else { return [] }
        return (try? await database.fetchHourlyRollups(since: start, limit: 200_000)) ?? []
    }

    /// Which apps went where before `start`, or nil while there is less than a day to compare with.
    func knownPairs(before start: Date) async -> Set<String>? {
        guard let database else { return nil }
        let history = (try? await database.fetchTotals(before: start)) ?? []
        return await Self.known(from: history, before: start)
    }

    @concurrent
    private nonisolated static func known(from history: [HourlyRollup], before start: Date) async -> Set<String>? {
        LineBoard.known(from: history, before: start)
    }

    // MARK: - Lifecycle

    func start() {
        guard !started else { return }
        started = true

        #if ICE_DEV
        isShowingDemo = DemoTraffic.isOn
        DemoTraffic.startClean()
        #endif
        snifferStore.attach(coordinator: extensionCoordinator)
        InterfaceResolver.shared.startMonitoring()

        terminationObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.flushBeforeTermination()
            }
        }
        for name in [NSWindow.didChangeOcclusionStateNotification, NSWindow.didBecomeKeyNotification, NSWindow.willCloseNotification] {
            let obs = NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.visibilityChanged()
                }
            }
            visibilityObservers.append(obs)
        }

        extensionCoordinator.onXPCConnected = { [weak self] in
            guard let self else { return }
            if self.extensionCoordinator.isInCharge { self.stopFallbackMonitor() }
            self.extensionCoordinator.pushPolicy(self.deepInspectPolicy)
            self.extensionCoordinator.pushFirewallPolicy(self.firewallPolicy)
            if let bundle = self.caManager.ca?.bundle {
                self.extensionCoordinator.pushCACredentials(bundle)
            }
            self.snifferStore.refreshInterfaces()
        }
        extensionCoordinator.onFilterRuns = { [weak self] runs in
            guard let self else { return }
            noteFilter(isMissing: !runs)
            if runs { setup.connected { self.explorer.say($0) } }
        }
        extensionCoordinator.onFlowEvents = { [weak self] in self?.ingest($0) }
        extensionCoordinator.onPendingConnectionPrompt = { [weak self] in self?.enqueuePendingPrompt($0) }
        extensionCoordinator.onFilterOff = { [weak self] in self?.noteFilter(isMissing: true) }
        extensionCoordinator.onReadingStopped = { [weak self] isStopped in
            self?.save("whether Ice reads along") { try await $0.saveCodable(isStopped, forKey: RecordReader.readingStoppedKey) }
        }
        extensionCoordinator.onFilterKnown = { [weak self] in self?.setup.decide(isFilterOn: $0) }
        #if ICE_DEV
        // Nobody asks macOS here, so nobody will hear from it either.
        if IceSharedContainer.isDevCopy {
            setup.decide(isFilterOn: true)
            DemoSetup.begin(setup)
        }
        #endif
        notificationManager.isWatched = { [weak self] in self?.hasVisibleWindow ?? false }
        notificationManager.save = { [weak self] told in self?.save("what was told") { try await $0.saveCodable(told, forKey: "told") } }

        Task { await begin() }
        keepBeat()
    }

    /// The saved settings come first. Whatever could change them, or act on them, has to wait: the extension would get rules
    /// nobody made, and keep them.
    private func begin() async {
        do {
            let opened = try await Self.openDatabase()
            database = opened
            #if ICE_DEV
            if isShowingDemo { await DemoTraffic.fillWeek(opened) }
            #endif
        } catch {
            Self.logger.error("Could not open the database: \(error.localizedDescription, privacy: .public)")
        }
        await loadSettings()

        networkProfileMonitor.mode = { [weak self] in self?.firewallPolicy.mode ?? .observeOnly }
        networkProfileMonitor.change = { [weak self] in self?.setFirewallMode($0) }
        networkProfileMonitor.start()
        updateManager.start()
        if UserDefaults.standard.bool(forKey: "ice_local_telemetry_exporter_enabled") {
            setTelemetryExporterEnabled(true)
        }

        extensionCoordinator.isWatched = isWatched
        extensionCoordinator.bootstrap(policy: deepInspectPolicy)
        if isShowingDemo { startDemo() } else { startFallbackMonitor(after: IceSharedContainer.isDevCopy ? .zero : .seconds(5)) }

        await loadRecord()
    }

    /// Opening an older or untidy file can mean rewriting it.
    @concurrent
    private nonisolated static func openDatabase() async throws -> FlowDatabase {
        try PrivateFile.makeFolder(IceSharedContainer.containerDirectory)
        // An earlier version left the rules readable for others, and they are only written again when they change.
        for url in [IceSharedContainer.policyURL, IceSharedContainer.firewallPolicyURL, IceSharedContainer.caBundleURL] { PrivateFile.close(url) }
        return try FlowDatabase.openOrStartOver(path: IceSharedContainer.databaseURL.path).database
    }

    /// The database has the settings, and so do the files the app sends to the extension from. Either will do.
    private func loadSettings() async {
        func saved<T: Decodable & Sendable>(_ type: T.Type, _ key: String, _ file: URL?) async -> T? {
            if let value = try? await database?.loadCodable(type, forKey: key) { return value }
            guard let file, let data = try? Data(contentsOf: file) else { return nil }
            Self.logger.notice("Read \(file.lastPathComponent, privacy: .public) because the database doesn't have it")
            return try? JSONDecoder().decode(type, from: data)
        }
        if let policy = await saved(DeepInspectPolicy.self, "deep_inspect_policy", IceSharedContainer.policyURL) { deepInspectPolicy = policy }
        if let policy = await saved(FirewallPolicy.self, "firewall_policy", IceSharedContainer.firewallPolicyURL) { firewallPolicy = policy }
        if let mutes = await saved([AlertMuteRule].self, "alert_mute_rules", nil) {
            alertMuteRules = mutes
            mutedRuleKeySet = Set(mutes.map(\.id))
        }
        guard let database else { return }
        if let told = await saved([NoticeQueue.Finding: Date].self, "told", nil) { notificationManager.remember(told) }
        baselines = (try? await database.loadBaselines()) ?? [:]
        trustedBinaryPins = (try? await database.loadTrustedBinaryPins()) ?? [:]
        savedSnapshots = (try? await database.listSnapshots()) ?? []
    }

    /// Once a second while somebody looks: a rate and a moving time axis have no event of their own. With no window open,
    /// only as often as the number in the menu bar changes, after something moved, and not at all without that number.
    /// It stops by itself, and the next event starts it again.
    private func keepBeat() {
        guard started, needsBeat else { return }
        // The first sign that something moves comes soon, also in the menu bar.
        let first: Duration = isWatched || menuBarRate == .still ? .seconds(1) : Self.unwatchedBeat
        // Somebody has just opened a window, and doesn't have to wait for the end of a long pause.
        if beat != nil, !isWatched || beatPause <= first { return }
        if beat == nil { lastCount = .now }
        beat?.cancel()
        beatPause = first
        beat = Task { [weak self] in
            while let pause = self?.beatPause {
                try? await Task.sleep(for: pause, tolerance: pause / 10)
                guard !Task.isCancelled, let self else { return }
                onBeat()
                guard needsBeat else { return beat = nil }
                beatPause = isWatched ? .seconds(1) : Self.unwatchedBeat
            }
        }
    }

    private static let unwatchedBeat = Duration.seconds(5)

    private var needsBeat: Bool {
        isWatched || countsBytes && (pendingBytesIn > 0 || pendingBytesOut > 0 || rates != (0, 0) || menuBarRate != .still)
    }

    /// Whether anybody wants to know how fast things go, and nobody else says it.
    private var countsBytes: Bool { !hearsReports && (showsMenuBarRate || isTelemetryExporterEnabled) }

    /// What moved while nobody counted didn't move just now.
    private func countAnew() {
        pendingBytesIn = 0
        pendingBytesOut = 0
        rates = (0, 0)
        sinceMenuBar = (0, 0)
        menuBarRate = .still
        lastCount = .now
    }

    /// Without the extension, somebody looks around every few seconds and says what changed.
    private var hearsReports: Bool { fallbackTask != nil && !fallbackIsWaiting && !isShowingDemo }

    private func startDemo() {
        #if ICE_DEV
        fallbackTask = Task { [weak self] in
            // What the rules stop, as the extension would.
            var stopped: Set<UUID> = []
            for await events in DemoTraffic.stream() {
                guard let self else { break }
                self.ingest(events.compactMap { event in
                    switch event {
                    case .flowStarted(var flow) where flow.state == .active && !flow.isLookup && self.firewallPolicy.cuts(flow, at: .now):
                        stopped.insert(flow.id)
                        (flow.state, flow.endedAt, flow.tlsInfo, flow.blockedByRuleName) = (.blocked, flow.startedAt, nil, "Block")
                        return .flowStarted(flow)
                    case .flowUpdated(let update) where stopped.contains(update.flowID): return nil
                    case .flowClosed(let close) where stopped.contains(close.flowID): return nil
                    default: return event
                    }
                })
            }
        }
        DemoTraffic.askLater { [weak self] in self?.enqueuePendingPrompt($0) }
        #endif
    }

    /// Without its filter the extension sees nothing, so Ice looks for itself, and says that it doesn't see everything.
    private func noteFilter(isMissing: Bool) {
        // `ice-cli` can't ask the extension, and has to say so as well.
        save("whether Ice sees every connection") { try await $0.saveCodable(isMissing, forKey: RecordReader.filterMissingKey) }
        guard isMissing else { return stopFallbackMonitor() }
        // Nobody will notice the end of what the filter had seen, and what goes on is found again.
        if fallbackTask == nil || fallbackIsWaiting {
            ingest(live.all.filter { $0.state == .active }.map { .flowClosed(FlowClose(flowID: $0.id, isUncounted: true)) })
        }
        startFallbackMonitor()
    }

    /// Until the extension is on, or while its filter is off. At the start the extension gets a moment to answer: it usually
    /// does within half a second, and has already told about the connections that are open.
    private func startFallbackMonitor(after delay: Duration = .zero) {
        guard fallbackTask == nil || fallbackIsWaiting, !isShowingDemo, !extensionCoordinator.isInCharge else { return }
        fallbackTask?.cancel()
        fallbackIsWaiting = delay > .zero
        fallbackTask = Task { [weak self, fallbackMonitor] in
            if delay > .zero {
                try? await Task.sleep(for: delay)
                guard !Task.isCancelled else { return }
                self?.fallbackIsWaiting = false
            }
            await fallbackMonitor.setWatched(self?.isWatched ?? false)
            for await report in fallbackMonitor.reports() {
                guard let self, !Task.isCancelled else { break }
                if !report.events.isEmpty { self.ingest(report.events) }
                self.noteRate(over: report.seconds)
            }
        }
    }

    private func stopFallbackMonitor() {
        guard let task = fallbackTask else { return }
        task.cancel()
        fallbackTask = nil
        fallbackIsWaiting = false
        // From here on nobody would notice their end.
        Task { ingest(await fallbackMonitor.finish()) }
        keepBeat()
    }

    /// The connections from before, and some tidying that nobody has to wait for.
    private func loadRecord() async {
        guard let database else { return }
        explorer.recordOpened()
        var recent = (try? await database.fetchRecentFlows(limit: 400, contents: false)) ?? []
        for index in recent.indices where recent[index].state == .active { recent[index].state = .closed }
        if !recent.isEmpty {
            live.addOlder(recent)
            lookForWarnings()
            enrichExternalFlowsWithFullASN()
            explorer.refresh()
        }
        try? await database.backfillFTSIfNeeded()
        try? await database.pruneFlows(keepLatest: Self.keptConnections)
        await database.pruneHourlyRollups(keepDays: 90)
        // Rows from versions that didn't compress them.
        while await database.compressLegacyRowsBatch(limit: 400) == 400 { await Task.yield() }
        await database.checkpointWAL()
        malloc_zone_pressure_relief(nil, 0)
    }

    // MARK: - Event Ingestion (Coalesced Per Batch)

    func ingest(_ events: [FlowEvent]) {
        guard !isCapturePaused, !events.isEmpty else { return }

        var changed: Set<UUID> = [], started: [UUID] = []
        /// The edit says whether search has to know.
        func change(_ id: UUID, _ edit: (inout NetworkFlow) -> Bool) {
            guard let isSearchable = live.change(id, edit) else { return }
            changed.insert(id)
            if isSearchable { pendingFTSFlowIDs.insert(id) }
        }

        for event in events {
            switch event {
            case .flowStarted(let flow):
                // It comes again when the extension had lost track of it, or when a batch had to be sent twice.
                if live.contains(flow.id) {
                    change(flow.id) { known in
                        guard known.state == .closed, flow.state == .active else { return false }
                        known.state = .active
                        known.endedAt = nil
                        return false
                    }
                    continue
                }
                start(flow)
                started.append(flow.id)
                changed.insert(flow.id)
                pendingFTSFlowIDs.insert(flow.id)

            case .flowUpdated(let update):
                change(update.flowID) { applyUpdate(update, to: &$0) }

            case .flowClosed(let close):
                change(close.flowID) { flow in
                    applyClose(close, to: &flow)
                    return false
                }

            case .payloadAppended(let flowID, let chunk):
                change(flowID) { flow in
                    applyPayload(chunk, to: &flow)
                    return false
                }

            case .httpExchangeCaptured(let flowID, let exchange):
                change(flowID) { flow in
                    applyExchange(exchange, to: &flow)
                    return true
                }
            }
        }
        guard !changed.isEmpty else { return }

        // Before anything is trimmed, which has to know what isn't written yet.
        if database != nil { pendingPersistFlowIDs.formUnion(changed) } else { pendingFTSFlowIDs.removeAll(); pendingContents.removeAll(); pendingWeight = 0 }
        if !started.isEmpty {
            if isTelemetryExporterEnabled { telemetryExporter.publishFlows(started.compactMap { live[$0] }) }
            trim()
        }
        lookForWarnings(in: changed)
        scheduleDatabaseFlush()
        keepBeat()
    }

    /// Whether the menu bar shows that there is something to look at. Only what changed can bring a warning, or take one back.
    /// What just happened can be news. What was in the record already, or is only judged anew, isn’t.
    private func lookForWarnings(in changed: Set<UUID>? = nil) {
        if let changed {
            for id in changed {
                guard let flow = live[id], !flow.anomalies.isEmpty else { warnings.remove(id); continue }
                let flags = flow.anomalies.filter { PlainWords.isWorthALook($0, in: flow) }
                if flags.isEmpty { warnings.remove(id); continue }
                warnings.insert(id)
                notificationManager.notice(flags, of: flow)
            }
        } else {
            warnings = Set(live.all.lazy.filter { flow in flow.anomalies.contains { PlainWords.isWorthALook($0, in: flow) } }.map(\.id))
        }
        if hasSomethingToLookAt == warnings.isEmpty { hasSomethingToLookAt = !warnings.isEmpty }
    }

    private func start(_ new: NetworkFlow) {
        var flow = new
        noteAnswers(flow.dnsInfo)
        if flow.ipIntelligence?.asn == nil {
            flow.ipIntelligence = IPIntelligenceClassifier.classifyFull(ip: flow.remoteHost, domain: flow.displayDestination)
        }
        if !flow.isLookup, flow.direction == .outbound, !AnomalyDetector.isPrivateOrLocalIP(flow.remoteHost),
           let beacon = beaconDetector.recordConnection(appKey: flow.process.appKey, destination: flow.displayDestination, at: flow.startedAt) {
            detectedBeacons[flow.id] = beacon
        }
        noteDNSTunnel(in: flow, at: flow.startedAt)
        judge(&flow)
        pendingBytesIn &+= flow.bytesIn
        pendingBytesOut &+= flow.bytesOut
        if flow.activity == nil {
            var activity = FlowActivity()
            activity.record(at: 0, bytesOut: flow.bytesOut, bytesIn: flow.bytesIn)
            flow.activity = activity
        }
        pendingContents.formUnion(flow.httpExchanges.map(\.id))
        pendingContents.formUnion(flow.payloadChunks.map(\.id))
        pendingWeight += flow.contentWeight
        live.add(flow)
    }

    private func noteAnswers(_ lookup: DNSInfo?) {
        guard let lookup, lookup.isResponse else { return }
        for answer in lookup.answers where answer.type == "A" || answer.type == "AAAA" { observedDNSIPs[answer.value] = true }
    }

    /// Lets the oldest go when there are too many.
    private func trim() {
        let leaving = live.trim()
        guard !leaving.isEmpty else { return }
        for flow in leaving {
            if pendingPersistFlowIDs.contains(flow.id) { keepUnwritten(flow) }
            detectedBeacons[flow.id] = nil
            detectedDNSTunnels[flow.id] = nil
            leaks[flow.id] = nil
            warnings.remove(flow.id)
        }
        explorer.keep(leaving)
    }

    static let mainWindow = "main"

    /// Whether the window with the connections can be seen. The one with packets has its own source, and the settings have
    /// nothing that moves.
    private var hasVisibleWindow: Bool {
        NSApp.windows.contains { window in
            window.identifier?.rawValue == Self.mainWindow
                && window.isVisible
                && !window.isMiniaturized
                && window.occlusionState.contains(.visible)
        }
    }

    func setMenuBarPopoverOpen(_ open: Bool) {
        isMenuBarPopoverOpen = open
        if open { explorer.refreshRecent() }
        visibilityChanged()
    }

    /// Whether anybody is looking at what happens right now.
    private var isWatched: Bool { isMenuBarPopoverOpen || hasVisibleWindow }

    /// Nothing is folded while no window can be seen, so the first look after that starts with an update.
    private func visibilityChanged() {
        // A window that is closing still counts as visible until it is gone.
        Task {
            let isWatched = isWatched
            if extensionCoordinator.isWatched != isWatched {
                extensionCoordinator.isWatched = isWatched
                await fallbackMonitor.setWatched(isWatched)
            }
            explorer.setVisible(hasVisibleWindow)
            if isWatched { keepBeat() }
        }
    }

    /// Soon while somebody looks, since the hourly lines are read from the record. Otherwise every 20 seconds: a connection
    /// that goes on is written again each time, and no more than that is lost in a crash. At once when a lot waits.
    private func scheduleDatabaseFlush() {
        guard database != nil else { return }
        let isFull = pendingWeight > Self.mostWaiting
        let due = isFull ? .now : max(.now, isWatched ? .now + .seconds(3) : lastWrite + .seconds(20))
        guard persistTask == nil || due < persistDue - (isFull ? .zero : .seconds(1)) else { return }
        persistTask?.cancel()
        persistDue = due
        persistTask = Task { [weak self] in
            try? await Task.sleep(until: due, tolerance: .seconds(1))
            guard let self, !Task.isCancelled else { return }
            self.persistTask = nil
            self.lastWrite = .now
            await self.flushPendingDatabaseWrites()
        }
    }

    /// Every connection that changed since the last write, and everything that may hold the lookups that led to them.
    private func takePendingWrites() -> Writes {
        let writes = Writes(
            flows: pendingPersistFlowIDs.compactMap { live[$0] ?? unwrittenFlows[$0] },
            searchable: pendingFTSFlowIDs, contents: pendingContents,
            all: unwrittenFlows.isEmpty ? live.all : live.all + unwrittenFlows.values
        )
        pendingPersistFlowIDs.removeAll(keepingCapacity: true)
        pendingFTSFlowIDs.removeAll(keepingCapacity: true)
        pendingContents.removeAll(keepingCapacity: true)
        writtenWeight += pendingWeight
        pendingWeight = 0
        unwrittenFlows.removeAll()
        unwrittenWeight = 0
        return writes
    }

    private struct Writes: Sendable {
        let flows: [NetworkFlow], searchable: Set<UUID>, contents: Set<UUID>
        let all: [NetworkFlow]

        nonisolated func write(to database: FlowDatabase) async throws {
            try await database.upsertFlows(flows, ftsDirtyIDs: searchable, contents: contents)
            await database.keepLookups(of: flows, in: all)
        }
    }

    /// After a write that failed. They go along with the next one.
    private func putBack(_ writes: Writes) {
        for flow in writes.flows {
            pendingPersistFlowIDs.insert(flow.id)
            // One that changed and left in the meantime is already waiting, in its newer version.
            if !live.contains(flow.id), unwrittenFlows[flow.id] == nil { keepUnwritten(flow) }
        }
        pendingFTSFlowIDs.formUnion(writes.searchable)
        pendingContents.formUnion(writes.contents)
        live.lighten(to: Self.mostUnwritten)
    }

    /// What was said may wait in memory for a disk that takes nothing any more, up to this much of it.
    private static let mostUnwritten = 64 << 20

    private func keepUnwritten(_ flow: NetworkFlow) {
        // Only a full disk gets this far, and that mustn't take the memory with it.
        guard unwrittenFlows.count < Self.keptConnections else { return }
        var flow = flow
        if unwrittenWeight + flow.contentWeight > Self.mostUnwritten { flow.dropContent() }
        unwrittenWeight += flow.contentWeight
        unwrittenFlows[flow.id] = flow
    }

    private func flushPendingDatabaseWrites() async {
        guard let db = database, !pendingPersistFlowIDs.isEmpty else { return }
        let clearing = clearings
        let writes = takePendingWrites()
        guard !writes.flows.isEmpty else { return }
        do {
            try await writes.write(to: db)
        } catch {
            Self.logger.error("Could not write \(writes.flows.count) connections: \(error.localizedDescription, privacy: .public)")
            if clearing == clearings { putBack(writes) }
            if case FlowDatabaseError.damaged = error { await startOver() }
            return
        }
        live.lighten(to: Self.contentRoom) { pendingPersistFlowIDs.contains($0) }
        if hasVisibleWindow { explorer.totalsChanged() }

        persistedWriteCount += writes.flows.count
        if persistedWriteCount >= 1_500 || writtenWeight > 256 << 20 {
            persistedWriteCount = 0
            writtenWeight = 0
            try? await db.pruneFlows(keepLatest: Self.keptConnections, mostBytes: Self.mostRecorded)
            await db.pruneHourlyRollups(keepDays: 90)
            await db.optimizeFTS()
            await db.checkpointWAL()
        }
    }

    /// The file broke while it was in use. What is in memory goes into a new one, and Ice goes on recording.
    private func startOver() async {
        database = nil
        do {
            database = try await Self.newDatabase()
            Self.logger.fault("The database was damaged, so there is a new one. The old one is next to it")
        } catch {
            Self.logger.fault("The database is damaged, and there can't be a new one: \(error.localizedDescription, privacy: .public)")
            return
        }
        let (policy, firewall, mutes) = (deepInspectPolicy, firewallPolicy, alertMuteRules)
        save("what Ice reads") { try await $0.saveCodable(policy, forKey: "deep_inspect_policy") }
        save("the rules") { try await $0.saveCodable(firewall, forKey: "firewall_policy") }
        save("what is fine") { try await $0.saveCodable(mutes, forKey: "alert_mute_rules") }
        scheduleDatabaseFlush()
    }

    @concurrent
    private nonisolated static func newDatabase() async throws -> FlowDatabase {
        try FlowDatabase.startOver(path: IceSharedContainer.databaseURL.path)
    }

    /// One step of taking Ice off this Mac.
    private func take(_ step: RemovalStep) async -> RemovalStep.Answer {
        #if ICE_DEV
        if IceSharedContainer.isDevCopy { return await DemoSetup.take(step) }
        #endif
        switch step {
        case .extension: return await extensionCoordinator.remove()
        case .certificate: return await caManager.remove()
        case .commandLineTool: return await systemIntegration.removeCLI()
        case .loginItem:
            guard systemIntegration.isLaunchAtLoginEnabled else { return .gone }
            systemIntegration.setLaunchAtLogin(false)
            return systemIntegration.launchAtLoginError.map { .kept(because: $0) } ?? .gone
        case .files:
            notificationManager.forget()
            flushBeforeTermination()
            return Removal.trashFiles()
        }
    }

    /// Writes what is still waiting before the app is gone. Nothing else runs in the meantime, so it has a deadline.
    private func flushBeforeTermination() {
        telemetryExporter.stop()
        updateManager.end()
        extensionCoordinator.finishSaving()
        persistTask?.cancel()
        persistTask = nil
        guard let db = database else { return }

        let writes = takePendingWrites()
        let sem = DispatchSemaphore(value: 0)
        Task.detached(priority: .userInitiated) {
            if !writes.flows.isEmpty { try? await writes.write(to: db) }
            await db.checkpointWALTruncate()
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + .milliseconds(1500))
    }

    /// Applies a `FlowUpdate` to an in-memory flow. Returns `true` if searchable metadata changed (needs FTS5 update).
    @discardableResult
    private func applyUpdate(_ update: FlowUpdate, to flow: inout NetworkFlow) -> Bool {
        let prevBytesOut = flow.bytesOut
        let wasZeroBytes = (flow.bytesOut == 0 && flow.bytesIn == 0)

        flow.bytesOut &+= update.bytesOutDelta
        flow.bytesIn &+= update.bytesInDelta
        flow.lastActivityAt = update.timestamp
        let offset = update.timestamp.timeIntervalSince(flow.startedAt)
        flow.activity?.record(at: offset, bytesOut: update.bytesOutDelta, bytesIn: update.bytesInDelta)
        if update.tlsInfo != nil, flow.tlsInfo == nil { flow.activity?.securedAt = max(0, offset) }
        pendingBytesOut &+= update.bytesOutDelta
        pendingBytesIn &+= update.bytesInDelta

        flow.learnPlace(from: update)

        var metadataChanged = false
        if let domain = update.resolvedDomain, !domain.isEmpty {
            if flow.resolvedDomain != domain {
                flow.resolvedDomain = domain
                flow.ipIntelligence = IPIntelligenceClassifier.classifyFull(ip: flow.remoteHost, domain: domain)
                metadataChanged = true
            }
        }
        if let tls = update.tlsInfo {
            flow.tlsInfo = tls
            metadataChanged = true
        }
        if let dns = update.dnsInfo {
            flow.dnsInfo = dns
            metadataChanged = true
            noteAnswers(dns)
        }
        if let deep = update.isDeepInspected, deep, !flow.isDeepInspected {
            flow.isDeepInspected = true
            metadataChanged = true
        }
        if let ruleName = update.blockedByRuleName, flow.blockedByRuleName != ruleName {
            flow.blockedByRuleName = ruleName
            metadataChanged = true
        }

        let crossedFirstBytes = wasZeroBytes && (flow.bytesOut > 0 || flow.bytesIn > 0)
        let crossedUploadThreshold = (prevBytesOut < 100_000 && flow.bytesOut >= 100_000)
            || (flow.bytesOut >= 100_000 && (update.bytesOutDelta >= 50_000 || update.bytesInDelta >= 50_000))

        let mayPassVPN = update.localHost != nil && deepInspectPolicy.alertOnVPNBypass

        if metadataChanged || crossedFirstBytes || crossedUploadThreshold || mayPassVPN {
            if detectedDNSTunnels[flow.id] == nil { noteDNSTunnel(in: flow, at: flow.lastActivityAt) }
            judge(&flow)
        }
        return metadataChanged
    }

    private func noteDNSTunnel(in flow: NetworkFlow, at time: Date) {
        guard let name = flow.dnsInfo?.queryName ?? flow.resolvedDomain, !name.isEmpty,
              let finding = dnsTunnelTracker.record(appKey: flow.process.appKey, domain: name, at: time)
        else { return }
        detectedDNSTunnels[flow.id] = finding
    }

    /// What there is to say about a connection, with everything known right now.
    private func anomalies(of flow: NetworkFlow) -> [AnomalyFlag] {
        AnomalyDetector.analyze(
            flow: flow,
            knownDomainsForApp: baselines[flow.process.appKey],
            hasPriorDNS: observedDNSIPs[flow.remoteHost] != nil,
            dnsVisibilityAvailable: extensionCoordinator.isWatching,
            beacon: detectedBeacons[flow.id],
            firewallPolicy: firewallPolicy,
            trustedBinaryPins: trustedBinaryPins,
            dnsTunnelFinding: detectedDNSTunnels[flow.id],
            alertOnVPNBypass: deepInspectPolicy.alertOnVPNBypass,
            hasActiveVPNTunnel: InterfaceResolver.shared.hasActiveVPNTunnel,
            mutedRuleKeys: mutedRuleKeySet,
            leaks: flow.isAbridged ? [] : leaks[flow.id] ?? (flow.payloadChunks.isEmpty ? [] : nil)
        )
    }

    private func judge(_ flow: inout NetworkFlow) { flow.anomalies = anomalies(of: flow) }

    private func applyClose(_ close: FlowClose, to flow: inout NetworkFlow) {
        flow.state = close.wasBlocked ? .blocked : .closed
        flow.endedAt = close.endedAt
        if let ruleName = close.blockedByRuleName {
            flow.blockedByRuleName = ruleName
        }
        // The closing totals can include bytes no report covered. They moved after the last report.
        let missedOut = close.totalBytesOut.map { $0 > flow.bytesOut ? $0 - flow.bytesOut : 0 } ?? 0
        let missedIn = close.totalBytesIn.map { $0 > flow.bytesIn ? $0 - flow.bytesIn : 0 } ?? 0
        let length = close.endedAt.timeIntervalSince(flow.startedAt)
        flow.activity?.record(at: length, bytesOut: missedOut, bytesIn: missedIn)
        if let totalOut = close.totalBytesOut { flow.bytesOut = totalOut }
        if let totalIn = close.totalBytesIn { flow.bytesIn = totalIn }
        flow.isUncounted = close.isUncounted
        if close.wasBlocked {
            judge(&flow)
        }
    }

    private func applyPayload(_ chunk: PayloadChunk, to flow: inout NetworkFlow) {
        if flow.payloadChunks.count < 64, !flow.payloadChunks.contains(where: { $0.id == chunk.id }) {
            flow.payloadChunks.append(chunk)
            pendingContents.insert(chunk.id)
            pendingWeight += chunk.weight
        }
        if chunk.isDecrypted {
            flow.isDeepInspected = true
        }
    }

    private func applyExchange(_ exchange: HTTPExchange, to flow: inout NetworkFlow) {
        if let existingIdx = flow.httpExchanges.firstIndex(where: { $0.id == exchange.id }) {
            flow.httpExchanges[existingIdx] = exchange
            pendingContents.insert(exchange.id)
            pendingWeight += exchange.weight
        } else if flow.httpExchanges.count < 200 {
            flow.httpExchanges.append(exchange)
            pendingContents.insert(exchange.id)
            pendingWeight += exchange.weight
        }
        leaks[flow.id] = SensitiveDataScanner.scan(exchange, after: leaks[flow.id] ?? [])
        if exchange.isDecrypted {
            flow.isDeepInspected = true
        }
        judge(&flow)
    }

    /// The only beat in the app. It does nothing for a window nobody can see.
    private func onBeat() {
        if hasVisibleWindow { explorer.refresh(onBeat: true) }
        if isMenuBarPopoverOpen { explorer.refreshRecent() }
        // Without the extension the bytes come in reports, and those say how much time they cover.
        if countsBytes { noteRate(over: max(1, (.now - lastCount) / .seconds(1))) }
    }

    /// How fast things went: everything that moved since the last time, over that many seconds.
    private func noteRate(over seconds: Double) {
        lastCount = .now
        rates = (Double(pendingBytesIn) / seconds, Double(pendingBytesOut) / seconds)
        sinceMenuBar.bytes += Double(pendingBytesIn + pendingBytesOut)
        sinceMenuBar.seconds += seconds
        pendingBytesIn = 0
        pendingBytesOut = 0
        // macOS draws the menu bar item anew on every screen for each new number, which costs more than everything else Ice
        // does with no window open. So it says how fast things went over the last three
        // seconds, or five while no window is open, and only the first sign comes at once.
        guard showsMenuBarRate, menuBarRate == .still || sinceMenuBar.seconds >= (isWatched ? 3 : 5) else { return }
        let rate = PlainWords.Rate(bytesPerSecond: UInt64(sinceMenuBar.bytes / sinceMenuBar.seconds))
        if menuBarRate != rate { menuBarRate = rate }
        sinceMenuBar = (0, 0)
    }

    /// For the local metrics endpoint, each time a program reads it.
    private func metrics() -> TelemetryMetricsSnapshot {
        var active = 0, blocked = 0, flagged = 0, critical = 0
        var totalIn: UInt64 = 0, totalOut: UInt64 = 0
        var apps: [String: TelemetryMetricsSnapshot.AppMetric] = [:]
        for flow in live.all {
            totalIn &+= flow.bytesIn
            totalOut &+= flow.bytesOut
            if flow.state == .active { active += 1 }
            if flow.isBlocked { blocked += 1 }
            if !flow.anomalies.isEmpty { flagged += 1 }
            if (flow.highestSeverity ?? .info) >= .warning { critical += 1 }
            let known = apps[flow.process.appKey]
            apps[flow.process.appKey] = TelemetryMetricsSnapshot.AppMetric(
                appName: known?.appName ?? flow.process.displayName,
                bytesIn: (known?.bytesIn ?? 0) &+ flow.bytesIn,
                bytesOut: (known?.bytesOut ?? 0) &+ flow.bytesOut,
                activeFlows: (known?.activeFlows ?? 0) + (flow.state == .active ? 1 : 0),
                totalFlows: (known?.totalFlows ?? 0) + 1
            )
        }
        let top = apps.values
            .sorted { ($0.activeFlows, $0.bytesIn &+ $0.bytesOut) > ($1.activeFlows, $1.bytesIn &+ $1.bytesOut) }
            .prefix(25)
        let runtime = extensionCoordinator.runtimeStatus
        return TelemetryMetricsSnapshot(
            activeFlows: active,
            totalFlows: live.count,
            blockedFlows: blocked,
            flaggedFlows: flagged,
            criticalAlerts: critical,
            totalBytesIn: totalIn,
            totalBytesOut: totalOut,
            rateInBytesPerSec: rates.in,
            rateOutBytesPerSec: rates.out,
            extensionMemoryBytes: UInt64(max(0, runtime.extensionMemoryMB * 1024 * 1024)),
            extensionDNSCacheEntries: runtime.dnsCacheEntries,
            extensionAuditCacheHitRatio: runtime.provenanceCacheHitRate,
            topApps: Array(top)
        )
    }

    // MARK: - User Actions & Deep Inspect Policy

    /// The connection whose packets are being recorded, so they can be shown on it.
    private(set) var recordedFlowID: UUID?

    func isRecording(_ flow: NetworkFlow) -> Bool { recordedFlowID == flow.id && snifferStore.status.isCapturing }

    func stopRecording() { snifferStore.stopCapture() }

    /// Records the packets of one connection, or of the next ones like it, and nothing else, with a filter in the kernel.
    func recordPackets(of flow: NetworkFlow) {
        snifferStore.stopCapture()
        snifferStore.clear()
        snifferStore.quickFilter = .all
        snifferStore.displayFilter = ""
        snifferStore.bpfFilterText = RecordingScope(of: flow, others: liveFlows.reversed()).filter
        snifferStore.useNetwork(flow.interfaceName)
        snifferStore.selectedModeKind = .managed
        recordedFlowID = flow.id
        #if ICE_DEV
        if isShowingDemo { return snifferStore.ingest(packets: DemoPackets.recording(of: flow)) }
        #endif
        snifferStore.startCapture()
    }

    func toggleGlobalDeepInspect(_ enabled: Bool) {
        deepInspectPolicy.isEnabled = enabled
        persistAndSyncPolicy()
    }

    /// Reads new connections of a whole app, or stops reading them.
    func setReading(_ isOn: Bool, app process: ProcessSnapshot) {
        if isOn {
            deepInspectPolicy.isEnabled = true
            if let bundle = process.bundleIdentifier {
                deepInspectPolicy.inspectedBundleIDs.insert(bundle)
            } else if !process.executablePath.isEmpty {
                deepInspectPolicy.inspectedExecutablePaths.insert(process.executablePath)
            }
        } else {
            if let bundle = process.bundleIdentifier { deepInspectPolicy.inspectedBundleIDs.remove(bundle) }
            deepInspectPolicy.inspectedExecutablePaths.remove(process.executablePath)
        }
        persistAndSyncPolicy()
    }

    func stopReading(bundleID: String) {
        deepInspectPolicy.inspectedBundleIDs.remove(bundleID)
        persistAndSyncPolicy()
    }

    func stopReading(path: String) {
        deepInspectPolicy.inspectedExecutablePaths.remove(path)
        persistAndSyncPolicy()
    }

    func isDeepInspectEnabled(forDomain domain: String) -> Bool {
        deepInspectPolicy.inspectedDomains.contains(domain.lowercased())
    }

    func toggleDeepInspect(forDomain domain: String) {
        let normalized = domain.lowercased()
        if deepInspectPolicy.inspectedDomains.contains(normalized) {
            deepInspectPolicy.inspectedDomains.remove(normalized)
        } else {
            deepInspectPolicy.isEnabled = true
            deepInspectPolicy.inspectedDomains.insert(normalized)
            deepInspectPolicy.bypassedDomains.remove(normalized)
        }
        persistAndSyncPolicy()
    }

    func toggleBypass(forDomain domain: String) {
        let normalized = domain.lowercased()
        if deepInspectPolicy.bypassedDomains.contains(normalized) {
            deepInspectPolicy.bypassedDomains.remove(normalized)
        } else {
            deepInspectPolicy.bypassedDomains.insert(normalized)
            deepInspectPolicy.inspectedDomains.remove(normalized)
        }
        persistAndSyncPolicy()
    }

    func resetDefaultBypassedDomains() {
        deepInspectPolicy.bypassedDomains = DeepInspectPolicy.defaultBypassedDomains
        persistAndSyncPolicy()
    }

    func addInspectedPort(_ port: UInt16) {
        guard port > 0 else { return }
        var ports = Set(deepInspectPolicy.effectiveInspectedPorts)
        guard ports.count < DeepInspectPolicy.maxInspectedPorts, ports.insert(port).inserted else { return }
        deepInspectPolicy.inspectedPorts = ports.sorted()
        persistAndSyncPolicy()
    }

    func removeInspectedPort(_ port: UInt16) {
        var ports = deepInspectPolicy.effectiveInspectedPorts.filter { $0 != port }
        guard !ports.isEmpty else { return }
        ports.sort()
        deepInspectPolicy.inspectedPorts = ports
        persistAndSyncPolicy()
    }

    func resetDefaultInspectedPorts() {
        deepInspectPolicy.inspectedPorts = DeepInspectPolicy.defaultInspectedPorts
        persistAndSyncPolicy()
    }

    func learnCurrentTrafficAsBaseline() {
        var pairs: [(appKey: String, domain: String)] = []
        var seen: Set<String> = []
        for flow in live.all {
            if let domain = AnomalyDetector.effectiveDomain(for: flow) {
                let key = "\(flow.process.appKey)|\(domain)"
                if seen.insert(key).inserted {
                    baselines[flow.process.appKey, default: []].insert(domain)
                    pairs.append((flow.process.appKey, domain))
                }
            }
        }
        reanalyzeFlows()
        if !pairs.isEmpty {
            let batch = pairs
            save("the known places") { try await $0.recordBaselines(batch) }
        }
    }

    // MARK: - Marked moments

    /// Remembers who talks to whom right now, so that later "new" can mean "since then".
    func saveForensicSnapshot(name: String) {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        guard let db = database else {
            let snap = SessionDiffEngine.captureSnapshot(name: trimmed, from: live.all)
            savedSnapshots.insert(snap, at: 0)
            return
        }
        let inMem = live.all
        Task { [weak self] in
            let since = Date().addingTimeInterval(-7 * 86_400)
            let dbFlows = (try? await db.queryFlows(from: since, to: Date(), limit: 2 * Self.keptConnections, contents: false)) ?? []
            let snap = await Self.snapshot(name: trimmed, of: inMem, and: dbFlows)
            do {
                try await db.saveSnapshot(snap)
                self?.savedSnapshots = try await db.listSnapshots()
            } catch {
                Self.logger.error("Could not save a marked moment: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    func deleteForensicSnapshot(name: String) {
        savedSnapshots.removeAll { $0.name == name }
        save("the removal of a marked moment") { try await $0.deleteSnapshot(name: name) }
    }

    @concurrent
    private nonisolated static func snapshot(name: String, of live: [NetworkFlow], and recorded: [NetworkFlow]) async -> ForensicSnapshot {
        SessionDiffEngine.captureSnapshot(name: name, from: mergeUniqueFlows(primary: live, secondary: recorded))
    }

    private nonisolated static func mergeUniqueFlows(primary: [NetworkFlow], secondary: [NetworkFlow]) -> [NetworkFlow] {
        var seen: Set<UUID> = []
        seen.reserveCapacity(primary.count + secondary.count)
        var out: [NetworkFlow] = []
        out.reserveCapacity(primary.count + secondary.count)
        for f in primary where seen.insert(f.id).inserted { out.append(f) }
        for f in secondary where seen.insert(f.id).inserted { out.append(f) }
        return out
    }

    func toggleBinaryPin(executablePath: String, displayName: String, sha256: String?) {
        guard !executablePath.isEmpty else { return }
        if trustedBinaryPins[executablePath] != nil {
            trustedBinaryPins.removeValue(forKey: executablePath)
        } else if let sha = sha256, !sha.isEmpty {
            trustedBinaryPins[executablePath] = TrustedBinaryPin(
                executablePath: executablePath,
                displayName: displayName,
                pinnedSHA256: sha
            )
        }
        reanalyzeFlows()
        let pins = trustedBinaryPins
        save("the watched files") { try await $0.saveTrustedBinaryPins(pins) }
    }

    // MARK: - Alert Mute / Silence Rules

    func muteAlert(appKey: String, appDisplayName: String, kind: AnomalyKind) {
        let rule = AlertMuteRule(appKey: appKey, appDisplayName: appDisplayName, anomalyKind: kind)
        guard !mutedRuleKeySet.contains(rule.id) else { return }
        alertMuteRules.insert(rule, at: 0)
        mutedRuleKeySet.insert(rule.id)
        notificationManager.drop(app: appKey, kind: kind)
        reanalyzeFlows()
        persistMuteRules()
    }

    func removeMuteRule(id: String) {
        alertMuteRules.removeAll { $0.id == id }
        mutedRuleKeySet.remove(id)
        reanalyzeFlows()
        persistMuteRules()
    }

    func clearAllMuteRules() {
        alertMuteRules.removeAll()
        mutedRuleKeySet.removeAll()
        reanalyzeFlows()
        persistMuteRules()
    }

    private func persistMuteRules() {
        let rules = alertMuteRules
        save("what is fine") { try await $0.saveCodable(rules, forKey: "alert_mute_rules") }
    }

    func setTelemetryExporterEnabled(_ enabled: Bool) {
        UserDefaults.standard.set(enabled, forKey: "ice_local_telemetry_exporter_enabled")
        telemetryExporterError = nil
        if enabled, !countsBytes { countAnew() }
        isTelemetryExporterEnabled = enabled
        // The last switch counts. One that hasn't begun yet must not start the server after it was switched off.
        telemetryStart?.cancel()
        telemetryStart = nil
        guard enabled else { return telemetryExporter.stop() }
        let metrics: LocalTelemetryExporter.Metrics = { [weak self] in await self?.metrics() ?? TelemetryMetricsSnapshot() }
        telemetryStart = Task {
            do {
                telemetryExporterPort = try await telemetryExporter.start(port: telemetryExporterPort, metrics: metrics)
            } catch is CancellationError {
                // Switched again before it was ready.
            } catch {
                telemetryExporterError = error.localizedDescription
                isTelemetryExporterEnabled = false
            }
        }
    }

    // MARK: - Trusted Binary SHA-256 Pinning

    func isBinaryPinned(_ executablePath: String) -> Bool {
        !executablePath.isEmpty && trustedBinaryPins[executablePath] != nil
    }

    func toggleBinaryPin(for process: ProcessSnapshot) {
        toggleBinaryPin(executablePath: process.executablePath, displayName: process.displayName, sha256: process.binarySHA256)
    }

    func clearFlows() {
        persistTask?.cancel()
        persistTask = nil
        clearings += 1
        pendingPersistFlowIDs.removeAll()
        pendingFTSFlowIDs.removeAll()
        pendingContents.removeAll()
        pendingWeight = 0
        unwrittenFlows.removeAll()
        unwrittenWeight = 0
        live.removeAll()
        leaks.removeAll()
        detectedBeacons.removeAll()
        detectedDNSTunnels.removeAll()
        beaconDetector.reset()
        dnsTunnelTracker.reset()
        warnings.removeAll()
        hasSomethingToLookAt = false
        explorer.forget()
        notificationManager.forget()
        save("the clearing") { try await $0.clearAllFlows() }
    }

    /// One-click Emergency Passthrough: immediately resets Ice to 100% passive observation
    /// (`Observe Only`, Deep Inspect OFF -> stops Transparent Proxy, stops Packet Sniffer).
    func activateEmergencyPassthrough() {
        if firewallPolicy.mode != .observeOnly {
            firewallPolicy.mode = .observeOnly
            persistAndSyncFirewallPolicy()
        }
        if deepInspectPolicy.isEnabled {
            deepInspectPolicy.isEnabled = false
            persistAndSyncPolicy()
        }
        if snifferStore.status.isCapturing {
            snifferStore.stopCapture()
        }
        pendingPrompts.removeAll()
        Self.logger.notice("Emergency Passthrough activated: Observe Only, Deep Inspect OFF, Sniffer stopped")
    }

    // MARK: - Opt-In Ask Mode Prompts

    func enqueuePendingPrompt(_ prompt: PendingConnectionPrompt) {
        if !pendingPrompts.contains(where: { $0.flowID == prompt.flowID }) {
            pendingPrompts.append(prompt)
            if pendingPrompts.count > 8 {
                pendingPrompts.removeFirst(pendingPrompts.count - 8)
            }
            dropLatePrompts()
        }
    }

    /// Takes away the questions that have run out of time, and comes back when the next one has.
    private func dropLatePrompts() {
        let now = Date()
        pendingPrompts.removeAll { $0.expiresAt <= now }
        promptTask?.cancel()
        promptTask = nil
        guard let next = pendingPrompts.map(\.expiresAt).min() else { return }
        promptTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(next.timeIntervalSince(now)))
            guard !Task.isCancelled else { return }
            self?.dropLatePrompts()
        }
    }

    func resolvePrompt(_ prompt: PendingConnectionPrompt, allow: Bool, rememberRule: Bool) {
        // A yes, or a rule, also answers for the other connections that wait for the same thing.
        pendingPrompts.removeAll { other in
            other.flowID == prompt.flowID || (allow || rememberRule) && other.process.appKey == prompt.process.appKey && other.remoteHost == prompt.remoteHost
                && other.resolvedDomain == prompt.resolvedDomain && other.remotePort == prompt.remotePort
        }
        if rememberRule {
            let host = prompt.resolvedDomain ?? prompt.remoteHost
            let isIP = AnomalyDetector.isIPLiteral(host)
            var rule = FirewallRule(
                name: "\(allow ? "Allow" : "Block") \(prompt.process.displayName) to \(host)",
                action: allow ? .allow : .block,
                direction: .outbound,
                domainPattern: isIP ? nil : host,
                ipOrCIDR: isIP ? host : nil,
                remotePort: prompt.remotePort
            )
            rule.concern(prompt.process)
            firewallPolicy.rules.insert(rule, at: 0)
            if !allow { followRules() }
            persistAndSyncFirewallPolicy()
            let app = AppParty.of(prompt.process).name, place = PlainWords.host(host)
            explorer.say(allow ? "\(app) may always reach \(place)." : "\(app) can’t reach \(place) any more.") { [weak self] in
                self?.deleteFirewallRule(id: rule.id)
            }
        }
        extensionCoordinator.resolveConnectionPrompt(flowID: prompt.flowID, allow: allow, rememberRule: rememberRule)
    }

    // MARK: - Firewall & Threat Intel Controls

    func setFirewallMode(_ mode: FirewallMode) {
        firewallPolicy.mode = mode
        persistAndSyncFirewallPolicy()
    }

    /// Whoever blocks something wants it blocked, here and once a network that isn't trusted is left.
    private func followRules() {
        if firewallPolicy.mode == .observeOnly { firewallPolicy.mode = .enforceRules }
        if networkProfileMonitor.modeElsewhere == .observeOnly { networkProfileMonitor.modeElsewhere = .enforceRules }
    }

    func addFirewallRule(_ rule: FirewallRule) {
        firewallPolicy.rules.insert(rule, at: 0)
        if rule.action == .block { followRules() }
        persistAndSyncFirewallPolicy()
        reanalyzeFlows()
    }

    func setFirewallRuleEnabled(_ enabled: Bool, id: UUID) {
        guard let idx = firewallPolicy.rules.firstIndex(where: { $0.id == id }) else { return }
        firewallPolicy.rules[idx].isEnabled = enabled
        persistAndSyncFirewallPolicy()
        reanalyzeFlows()
    }

    func deleteFirewallRule(id: UUID) {
        firewallPolicy.rules.removeAll { $0.id == id }
        persistAndSyncFirewallPolicy()
        reanalyzeFlows()
    }

    func moveFirewallRules(fromOffsets: IndexSet, toOffset: Int) {
        firewallPolicy.rules.move(fromOffsets: fromOffsets, toOffset: toOffset)
        persistAndSyncFirewallPolicy()
    }

    func threatCategoryAction(for category: ThreatListCategory) -> ThreatListAction {
        firewallPolicy.threatCategoryActions[category] ?? .off
    }

    func setThreatCategoryAction(_ category: ThreatListCategory, action: ThreatListAction) {
        firewallPolicy.threatCategoryActions[category] = action
        if action == .block { followRules() }
        persistAndSyncFirewallPolicy()
        reanalyzeFlows()
    }

    @discardableResult
    func importCustomThreatDomains(fromText text: String) async -> Int {
        let parsed = await Self.domains(in: text)
        guard !parsed.isEmpty else { return 0 }
        firewallPolicy.customThreatDomains.formUnion(parsed)
        if (firewallPolicy.threatCategoryActions[.custom] ?? .off) == .off {
            firewallPolicy.threatCategoryActions[.custom] = .alertOnly
        }
        persistAndSyncFirewallPolicy()
        reanalyzeFlows()
        return parsed.count
    }

    /// A hosts file with 170,000 lines takes most of a second.
    @concurrent
    private nonisolated static func domains(in text: String) async -> Set<String> {
        ThreatIntelCatalog.parseDomainList(text: text)
    }

    func clearCustomThreatDomains() {
        firewallPolicy.customThreatDomains.removeAll()
        persistAndSyncFirewallPolicy()
        reanalyzeFlows()
    }

    /// Blocks and says so, with a way back that also restores the mode the block may have switched on.
    func block(host: String, minutes: Int? = nil) {
        let modes = modes, before = Set(firewallPolicy.rules.map(\.id))
        quickBlockHost(host, durationMinutes: minutes)
        sayBlocked(host, minutes: minutes, modes: modes, before: before)
    }

    func block(app process: ProcessSnapshot, minutes: Int? = nil) {
        let modes = modes, before = Set(firewallPolicy.rules.map(\.id))
        var rule = FirewallRule(
            name: "Block \(process.displayName)", action: .block, direction: .outbound,
            expiresAt: minutes.map { Date().addingTimeInterval(Double($0) * 60) }
        )
        rule.concern(process)
        // Macs have programs that end before anybody can ask who they were. A rule about nobody would be one about everybody.
        guard rule.bundleIdentifier != nil || rule.executablePath != nil else {
            return explorer.say("Ice doesn’t know which app this was, so it can’t block it.")
        }
        addFirewallRule(rule)
        sayBlocked(AppParty.of(process).name, minutes: minutes, modes: modes, before: before)
    }

    /// Lines that were cut in the list, all of one stroke together. `mend` is called when it is taken back.
    func cut(_ cuts: [Cut], mend: @escaping () -> Void) {
        guard !cuts.isEmpty else { return }
        let modes = modes, before = Set(firewallPolicy.rules.map(\.id))
        firewallPolicy.rules.insert(contentsOf: cuts.flatMap(\.rules), at: 0)
        followRules()
        persistAndSyncFirewallPolicy()
        reanalyzeFlows()
        sayBlocked(Cut.words(cuts), modes: modes, before: before, then: mend)
        explorer.refresh()
    }

    /// Takes away whatever rule keeps an app from where a line goes, also one about more than this line.
    func allow(_ line: LineBoard.Line) {
        let before = firewallPolicy.rules
        for flow in explorer.flows(of: line) where !flow.isLookup {
            while let rule = blockingRule(for: flow) { firewallPolicy.rules.removeAll { $0.id == rule.id } }
        }
        guard firewallPolicy.rules != before else { return }
        persistAndSyncFirewallPolicy()
        reanalyzeFlows()
        explorer.refresh()
        explorer.say("\(line.app.name) can reach \(line.host) again.") { [weak self] in
            self?.firewallPolicy.rules = before
            self?.persistAndSyncFirewallPolicy()
            self?.reanalyzeFlows()
            self?.explorer.refresh()
        }
    }

    private var modes: (here: FirewallMode, elsewhere: FirewallMode?) { (firewallPolicy.mode, networkProfileMonitor.modeElsewhere) }

    private func sayBlocked(_ name: String, minutes: Int?, modes: (here: FirewallMode, elsewhere: FirewallMode?), before: Set<UUID>) {
        let length = minutes.map { $0 == 60 ? " for an hour" : " for \($0) minutes" } ?? ""
        sayBlocked("\(name) is blocked\(length).", modes: modes, before: before)
    }

    private func sayBlocked(_ words: String, modes: (here: FirewallMode, elsewhere: FirewallMode?), before: Set<UUID>, then: @escaping () -> Void = {}) {
        explorer.say(words) { [weak self] in
            guard let self else { return }
            defer {
                then()
                self.explorer.refresh()
            }
            for rule in self.firewallPolicy.rules where !before.contains(rule.id) { self.deleteFirewallRule(id: rule.id) }
            self.networkProfileMonitor.modeElsewhere = modes.elsewhere
            self.setFirewallMode(modes.here)
        }
    }

    /// The rule that would stop this connection if it were opened again.
    func blockingRule(for flow: NetworkFlow) -> FirewallRule? {
        let now = Date()
        return firewallPolicy.rules.first { rule in
            guard rule.action == .block, rule.isEnabled, !rule.isExpired(at: now) else { return false }
            return FirewallRuleEngine.matches(
                rule: rule,
                direction: flow.direction,
                bundleID: flow.process.bundleIdentifier,
                executablePath: flow.process.executablePath,
                codeSigning: flow.process.codeSigning,
                runtimeCodeSigningValid: flow.process.runtimeCodeSigningValid,
                domain: flow.resolvedDomain,
                remoteIP: flow.remoteHost,
                remotePort: flow.remotePort
            )
        }
    }

    // MARK: - Reading what's inside

    /// Reading needs a certificate this Mac trusts. Returns false while there is none, so the caller can lead there.
    func toggleReading(_ flow: NetworkFlow, onlyHost: Bool = false) -> Bool {
        if isReading(flow) {
            setReading(false, app: flow.process)
            if isDeepInspectEnabled(forDomain: flow.displayDestination) { toggleDeepInspect(forDomain: flow.displayDestination) }
            explorer.say("Ice no longer reads what \(AppParty.of(flow.process).name) says.")
            return true
        }
        guard caManager.isTrustedBySystem || isShowingDemo else { return false }
        if onlyHost {
            toggleDeepInspect(forDomain: flow.displayDestination)
        } else {
            setReading(true, app: flow.process)
        }
        let suffix = flow.transportProtocol == .udp
            ? (deepInspectPolicy.fallbackHTTP3 ? " by switching them to HTTP/2" : ", except over HTTP/3")
            : ""
        explorer.say("Ice reads new connections \(whatIsRead(flow))\(suffix).")
        return true
    }

    func isReading(_ flow: NetworkFlow) -> Bool {
        deepInspectPolicy.isEnabled && (isReadingApp(flow.process) || isDeepInspectEnabled(forDomain: flow.displayDestination))
    }

    private func isReadingApp(_ process: ProcessSnapshot) -> Bool {
        process.bundleIdentifier.map(deepInspectPolicy.inspectedBundleIDs.contains) == true
            || deepInspectPolicy.inspectedExecutablePaths.contains(process.executablePath)
    }

    /// What the reader chose that makes Ice read connections like this one.
    func whatIsRead(_ flow: NetworkFlow) -> String {
        isReadingApp(flow.process) ? "from \(AppParty.of(flow.process).name)" : "to \(PlainWords.host(flow.displayDestination))"
    }

    /// Accepts a warning for good, for this app. The receipt takes it back.
    func accept(_ flag: AnomalyFlag, for flow: NetworkFlow) {
        let key = flow.process.appKey, name = AppParty.of(flow.process).name
        let before = Set(alertMuteRules.map(\.id))
        muteAlert(appKey: key, appDisplayName: name, kind: flag.kind)
        explorer.refresh()
        explorer.say("Ice won’t point this out for \(name) again.") { [weak self] in
            guard let self else { return }
            for rule in self.alertMuteRules where !before.contains(rule.id) { self.removeMuteRule(id: rule.id) }
        }
    }

    func quickBlockHost(_ host: String, durationMinutes: Int? = nil) {
        let normalized = host.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty else { return }
        let expiresAt = durationMinutes.map { Date().addingTimeInterval(Double($0) * 60.0) }
        let isIP = AnomalyDetector.isIPLiteral(normalized)
        let rule = FirewallRule(
            name: "Block \(normalized)",
            action: .block,
            direction: .any,
            domainPattern: isIP ? nil : normalized,
            ipOrCIDR: isIP ? normalized : nil,
            expiresAt: expiresAt
        )
        addFirewallRule(rule)
    }

    func syncCAToExtension() {
        if let bundle = caManager.ca?.bundle {
            extensionCoordinator.pushCACredentials(bundle)
        }
    }

    private func enrichExternalFlowsWithFullASN() {
        live.changeAll { flow in
            guard flow.ipIntelligence?.asn == nil, !AnomalyDetector.isPrivateOrLocalIP(flow.remoteHost) else { return }
            let known = IPIntelligenceClassifier.classifyFull(ip: flow.remoteHost, domain: flow.resolvedDomain)
            if known.asn != nil || known.countryCode != nil { flow.ipIntelligence = known }
        }
        lookForWarnings()
    }

    private func reanalyzeFlows() {
        live.changeAll { $0.anomalies = anomalies(of: $0) }
        lookForWarnings()
        explorer.refresh()
    }

    private func persistAndSyncPolicy() {
        let policy = deepInspectPolicy
        extensionCoordinator.pushPolicy(policy)
        save("what Ice reads") { try await $0.saveCodable(policy, forKey: "deep_inspect_policy") }
    }

    private func persistAndSyncFirewallPolicy() {
        let policy = firewallPolicy
        extensionCoordinator.pushFirewallPolicy(policy)
        save("the rules") { try await $0.saveCodable(policy, forKey: "firewall_policy") }
    }

    /// Writes in the background. Ice goes on if that fails, and the log says what is missing.
    private func save(_ what: String, _ write: @escaping @Sendable (FlowDatabase) async throws -> Void) {
        guard let database else { return }
        Task {
            do {
                try await write(database)
            } catch {
                Self.logger.error("Could not save \(what, privacy: .public): \(error.localizedDescription, privacy: .public)")
            }
        }
    }
}

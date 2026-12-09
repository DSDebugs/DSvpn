import Clash
import Foundation
import Network
import NetworkExtension
import Observation
import SwiftUI
import UIKit

@Observable
@MainActor
final class VPNModel {
    static let shared = VPNModel()
    var status: NEVPNStatus = .invalid
    private(set) var selected = WARPEndpoint.placeholder(for: UserSettings())
    private(set) var settings = UserSettings()
    private(set) var routingLastUpdated: Date?
    private(set) var routingDownloading = false
    private(set) var splitRuleConfig: SplitRuleConfig = SplitRuleStore.shared.loadConfig()
    private(set) var updatingSplitRules = false
    private(set) var compilingSplitRules = false
    private(set) var splitRuleIssue: String?
    private(set) var publishedSplitRevision: String?
    private var splitPublishTask: Task<String?, Never>?
    @ObservationIgnored private var splitPublishID = UUID()
    private static let pendingSplitKey = "split-index-needs-publication-v1"
    var splitStatusText: String {
        if compilingSplitRules || updatingSplitRules { return "正在同步规则…" }
        if splitRuleIssue != nil { return "分流更新未完成" }
        guard let revision = publishedSplitRevision else { return "规则尚未发布" }
        if active && settings.routing.mode == .split {
            return runtimeState?.routingRevision == revision ? "分流已生效" : "等待隧道确认"
        }
        return "分流索引已就绪"
    }
    @ObservationIgnored private var routingJob: (region: RoutingRegion, id: UUID, task: Task<Void, Never>)?
    @ObservationIgnored private var routingSyncPending = false
    @ObservationIgnored private var routingSyncTask: Task<Void, Never>?
    private(set) var progress = PreparationProgress.initial
    private(set) var optimizationCompletedAt: Date?
    private var completedOptimizationStage: PreparationProgress?
    private var hideOptimizationStatus = false
    private var connectionProgress: LocalizedText?
    private(set) var automaticSelection = true
    private(set) var switching = false
    private(set) var disconnectingForOptimization = false
    private(set) var measuring = false
    private(set) var testingNodeIDs = Set<String>()
    private var verifiedRuntime: ActiveTunnelState?
    @ObservationIgnored private var connectionTask: Task<Void, Never>?
    @ObservationIgnored private var stoppingConnection = false
    private(set) var measurements: [String: NodeMeasurement] = [:]
    private(set) var connectionLocation: ConnectionLocation?
    private(set) var connectionLatency: Int?
    private(set) var connectedAt: Date?
    private(set) var trafficStats: TrafficStats = TrafficStatsStore.shared.load()
    private(set) var todayTrafficBytes: UInt64 = 0
    private(set) var totalTrafficBytes: UInt64 = 0

    var todayRxBytes: UInt64 { trafficStats.todayRxBytes }
    var todayTxBytes: UInt64 { trafficStats.todayTxBytes }

    var configuredTrafficSummary: TrafficSummary {
        trafficStats.summary(for: settings.trafficDisplayPeriod, billingDay: settings.trafficBillingDay)
    }
    private(set) var networkTypeLabel: String = "Wi-Fi"
    private(set) var nodeLocations: [String: ConnectionLocation] = [:]
    private(set) var switchingTargetID: String?
    var nodeSwitchError: String?
    var nodeRefreshNotice: String?
    private struct RefreshBenchmark {
        let endpoint: WARPEndpoint
        let latencyMS: Int
        let probeResult: ProbeResult?
        let measurement: NodeMeasurement?
    }
    @ObservationIgnored private var pendingRefreshBenchmark: RefreshBenchmark?
    @ObservationIgnored private var trafficPollTask: Task<Void, Never>?
    @ObservationIgnored private var pathMonitor: NWPathMonitor?
    @ObservationIgnored private var currentPhysicalInterface: String?
    private(set) var preparingApp = false
    private(set) var hasLoadedVPNStatus = false
    private(set) var authorizingVPN = false
    @ObservationIgnored private let networkAccessPrimer = NetworkAccessPrimer()
    @ObservationIgnored private let watchdog = TunnelWatchdog()
    @ObservationIgnored private var autoProtocolAttempted: Set<WARPProtocol> = []
    @ObservationIgnored private var measurementTask: Task<Void, Never>?
    @ObservationIgnored private var measurementOrigin: CachedNodeChoice?
    var displaySelected: WARPEndpoint { measurementOrigin?.endpoint ?? selected }
    var displayAutomatic: Bool { measurementOrigin?.automatic ?? automaticSelection }
    var selectionUnavailable: Bool { switching || scanning || measuring || disconnectingForOptimization || active && !connected }
    var nodeSwitchingUnavailable: Bool { switching || measuring || disconnectingForOptimization || (active && !connected) }
    var canChangeProtocol: Bool { !switching && !measuring && !disconnectingForOptimization && (!active || connected) }
    var routingUsesGlobalFallback: Bool {
        guard settings.routing.mode == .split else { return false }
        return routingLastUpdated == nil || connected && runtimeState?.routingRevision == nil
    }
    var canOptimize: Bool {
        initialized && !switching && !measuring && !disconnectingForOptimization && (!active || connected)
    }
    var canTestCachedNodes: Bool {
        guard !selectionUnavailable, let cache, let account = try? accounts.load(selected.kind) else { return false }
        if connected {
            return cache.canExport(for: account, family: addressFamily) && cache.results.contains { $0.endpoint == selected }
        }
        return cache.isValid(for: account, now: Date(), family: addressFamily, settings: cacheValidationSettings)
    }
    @ObservationIgnored private var runningSettings: UserSettings?
    @ObservationIgnored private var runtimeState: ActiveTunnelState?
    @ObservationIgnored private var switchingTask: Task<Void, Never>?
    @ObservationIgnored private var verificationID = UUID()
    var effectiveSettings: UserSettings { (active ? runningSettings ?? settings : settings).connectionSettings }
    private var cacheValidationSettings: UserSettings { effectiveSettings.withCachePolicy(from: settings) }
    var addressFamily: IPAddressFamily { effectiveSettings.addressFamily }
    var selectionKey: String { "\(effectiveSettings.protocolKey):\(addressFamily.rawValue)" }
    private var choiceKey: String { "node-choice.\(selectionKey)" }
    var results: [String: ProbeResult] = [:]
    var endpoints: [WARPEndpoint] = []
    var scanning = false
    private(set) var resumablePreparation = false
    var verifying = false
    var message: LocalizedText = "正在检查注册与节点缓存"
    var trace = ""
    var errorMessage: String?
    var cache: NodeCache?
    @ObservationIgnored private var manager: NETunnelProviderManager?
    @ObservationIgnored private let accounts = KeychainAccountStore()
    @ObservationIgnored private let caches = NodeCacheStore()
    @ObservationIgnored private let checkpoints = OptimizationCheckpointStore()
    @ObservationIgnored private var preparationTask: Task<Void, Never>?
    @ObservationIgnored private var restartOptimizationAfterDisconnect = false
    @ObservationIgnored private var generation = UUID()
    @ObservationIgnored private var pendingAutoConnect: UUID?
    @ObservationIgnored private var taskKind: WARPProtocol?
    @ObservationIgnored private var taskFamily: IPAddressFamily?
    @ObservationIgnored private var taskPreference: UserSettings.ProtocolPreference?
    @ObservationIgnored private var observer: NSObjectProtocol?
    @ObservationIgnored private var diagnosticsReportTask: Task<String, Never>?
    @ObservationIgnored private let offlineSettingsRoot: URL? = {
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains("--test-offline-ui") {
            return FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("OfflineUITestSettings", isDirectory: true)
        }
        #endif
        return nil
    }()
    @ObservationIgnored private var backgroundTask = UIBackgroundTaskIdentifier.invalid
    #if DEBUG
    @ObservationIgnored private var testBackgroundDeadline: Task<Void, Never>?
    #endif
    @ObservationIgnored private var initialized = false
    @ObservationIgnored private var foreground = true
    @ObservationIgnored private var taskFingerprint: String?
    @ObservationIgnored private var taskCacheLifetime: TimeInterval?

    var active: Bool { [.connected, .connecting, .reasserting, .disconnecting].contains(status) }
    private var systemConnected: Bool { status == .connected }
    var connected: Bool { systemConnected && verifiedRuntime != nil && verifiedRuntime == runtimeState }
    var displayedVPNStatus: NEVPNStatus {
        if authorizingVPN && !active || systemConnected && !connected { return .connecting }
        return status
    }
    var homeProgressTitle: String? {
        if let connectionProgress { return connectionProgress.localized(in: settings.language) }
        if displayedVPNStatus == .connecting || displayedVPNStatus == .reasserting || switching {
            return LocalizedText(statusLabel).localized(in: settings.language)
        }
        guard !active, !hideOptimizationStatus else { return nil }
        if let completedOptimizationStage {
            return completedOptimizationStage.localizedDisplayTitle(in: settings.language)
        }
        if scanning || resumablePreparation || progress.stage == .failed {
            return progress.localizedDisplayTitle(in: settings.language)
        }
        return nil
    }
    var showsPreparationDetail: Bool {
        scanning || disconnectingForOptimization || (!active && !hideOptimizationStatus && (resumablePreparation || progress.stage == .failed))
    }
    var cacheIsFresh: Bool {
        guard let cache, let account = try? accounts.load(selected.kind) else { return false }
        return cache.isValid(for: account, now: Date(), family: addressFamily, settings: cacheValidationSettings)
    }
    var shortVersionLabel: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? AppIdentity.fallbackVersion
    }
    var versionLabel: String {
        "\(shortVersionLabel) (\(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") ?? ""))"
    }
    var statusLabel: String {
        if switching { return "正在切换" }
        switch displayedVPNStatus {
        case .connected: return "已连接"
        case .connecting: return "正在连接"
        case .disconnecting: return "正在断开"
        case .reasserting: return "正在恢复"
        default: return "未连接"
        }
    }

    func prepare(allowOptimization: Bool = true) async {
        reloadPersistedTraffic()
        reloadSplitRules()
        startNetworkPathMonitor()
        guard !initialized, !preparingApp else { return }
        // Unit-test hosts must not register real devices or start the process-global core.
        if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
            || NSClassFromString("XCTestCase") != nil { return }
        if !allowOptimization || UIApplication.shared.applicationState == .background { foreground = false }
        preparingApp = true
        defer {
            hasLoadedVPNStatus = true
            preparingApp = false
            discardRetiredRoutingRules()
            if foreground {
                verifyRestoredTunnel()
            }
        }
        if let offlineSettingsRoot {
            try? FileManager.default.createDirectory(at: offlineSettingsRoot, withIntermediateDirectories: true)
        }
        initialized = true
        if offlineSettingsRoot == nil {
            Diagnostics.reset("app")
            if foreground { networkAccessPrimer.start() }
        }
        do {
            settings = try UserSettings.load(root: offlineSettingsRoot)
        } catch {
            Diagnostics.record("settings load failed, resetting to defaults: \(error.localizedDescription)", process: "app")
            if let dir = try? offlineSettingsRoot ?? WARPConfiguration.container() {
                let broken = dir.appendingPathComponent("settings.json")
                let backup = dir.appendingPathComponent("settings.json.corrupt")
                try? FileManager.default.removeItem(at: backup)
                try? FileManager.default.moveItem(at: broken, to: backup)
            }
            settings = UserSettings()
            try? settings.save(root: offlineSettingsRoot)
        }
        #if DEBUG
        let arguments = ProcessInfo.processInfo.arguments
        if let argument = arguments.first(where: { $0.hasPrefix("--protocol=") }),
           let kind = WARPProtocol(rawValue: String(argument.dropFirst("--protocol=".count))) { settings.tunnelProtocol = kind }
        if let argument = arguments.first(where: { $0.hasPrefix("--family=") }),
           let family = IPAddressFamily(rawValue: String(argument.dropFirst("--family=".count))) { settings.addressFamily = family }
        if arguments.contains("--default-settings") {
            let kind = settings.tunnelProtocol; let family = settings.addressFamily
            settings = UserSettings(); settings.tunnelProtocol = kind; settings.addressFamily = family
        }
        if let argument = arguments.first(where: { $0.hasPrefix("--settings-json=") }),
           let data = Data(base64Encoded: String(argument.dropFirst("--settings-json=".count))),
           let value = try? JSONDecoder().decode(UserSettings.self, from: data).validated() { settings = value }
        try? settings.save(root: offlineSettingsRoot)
        #endif
        selected = WARPEndpoint.placeholder(for: settings)
        loadRoutingDate()
        if offlineSettingsRoot != nil { initialized = false; return }
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = managers.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == WARPConfiguration.providerID }
            refreshStatus()
        } catch {
            // Discovering a saved VPN is optional before the user's first connection. System
            // preference authorization errors must not stop internet access or registration.
            Diagnostics.record("VPN preferences not yet available: \(error.localizedDescription)", process: "app")
        }
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.refreshStatus() }
        }
        if foreground, active, selected.kind != settings.tunnelProtocol {
            beginProtocolSwitch(to: settings.tunnelProtocol, previousSettings: settings.forProtocol(selected.kind))
        } else { startPreparation(allowOptimization: foreground) }
    }

    func selectProtocol(_ kind: WARPProtocol) {
        guard canChangeProtocol, kind != settings.tunnelProtocol else { return }
        var value = settings; value.tunnelProtocol = kind
        do { try applySettings(value) } catch { fail(error) }
    }

    func selectProtocolPreference(_ preference: UserSettings.ProtocolPreference) {
        guard canChangeProtocol, preference != settings.protocolPreference else { return }
        var value = settings
        value.protocolPreference = preference
        if let concrete = preference.concreteProtocol {
            value.tunnelProtocol = concrete
        } else {
            autoProtocolAttempted.removeAll()
            value.tunnelProtocol = bestCachedProtocol(family: value.addressFamily)
        }
        do { try applySettings(value) } catch { fail(error) }
    }

    func selectRoutingMode(_ mode: RoutingMode) {
        guard mode != settings.routing.mode else { return }
        var value = settings
        value.routing.mode = mode
        do { try applySettings(value) } catch { fail(error) }
    }

    func selectAddressFamily(_ family: IPAddressFamily) {
        var value = settings; value.addressFamily = family
        do { try applySettings(value) } catch { fail(error) }
    }

    func setTheme(_ theme: UserSettings.Theme) {
        var value = settings; value.theme = theme
        do { try applySettings(value) } catch { fail(error) }
    }

    func applySettings(_ value: UserSettings) throws {
        let value = try value.validated()
        guard !switching, !measuring, !disconnectingForOptimization else { throw WARPError.message("正在切换或测试，请稍候。") }
        let old = settings
        let protocolChanged = old.protocolKey != value.protocolKey
        let preferenceChanged = old.protocolPreference != value.protocolPreference
        let regionChanged = old.routing.region != value.routing.region
        guard !active || connected || !protocolChanged else { throw WARPError.message("连接状态正在变化，请稍后切换协议。") }
        if regionChanged { try routingStore.retire(region: old.routing.region) }
        try value.save(root: offlineSettingsRoot)
        settings = value
        if old.routing != value.routing {
            if regionChanged {
                routingJob?.task.cancel()
                if offlineSettingsRoot == nil { UserDefaults.standard.removeObject(forKey: routingCheckKey(old.routing.region)) }
                loadRoutingDate()
            }
            scheduleRoutingSync()
            discardRetiredRoutingRules()
        }
        if !value.autoConnectAfterOptimization { pendingAutoConnect = nil }
        if old.autoFailover != value.autoFailover { updateWatchdog() }
        if offlineSettingsRoot == nil { UserDefaults.standard.set(value.tunnelProtocol.rawValue, forKey: "selectedProtocol") }
        if connected, protocolChanged {
            beginProtocolSwitch(to: value.tunnelProtocol, previousSettings: old)
            return
        }
        if active {
            if preferenceChanged && value.protocolPreference == .auto {
                let sibling: WARPProtocol = (value.tunnelProtocol == .awg) ? .wg : .awg
                if !hasValidCache(for: sibling, family: addressFamily, settings: effectiveSettings) {
                    message = "另一协议暂无缓存，断开后将自动补测并择优"
                }
            } else if old.measurementFingerprint != value.measurementFingerprint || old.cacheLifetime != value.cacheLifetime {
                message = "设置已保存，网络与优选设置将在断开后应用"
            }
            return
        }
        let changed = protocolChanged || old.measurementFingerprint != value.measurementFingerprint
        if changed {
            completedOptimizationStage = nil
            selected = WARPEndpoint.placeholder(for: value)
            cache = nil; endpoints = []; results = [:]; trace = ""; errorMessage = nil
        }
        if changed || old.cacheLifetime != value.cacheLifetime || (preferenceChanged && value.protocolPreference == .auto) {
            startPreparation()
        }
    }

    func chooseAutomatic() {
        guard !nodeSwitchingUnavailable, let cache, let first = preferredNode(in: cache) else { return }
        nodeSwitchError = nil
        if scanning { preparationTask?.cancel(); scanning = false }
        if connected { beginNodeSwitch(to: first, automatic: true); return }
        automaticSelection = true; UserDefaults.standard.set("auto", forKey: choiceKey)
        selected = first
    }
    func chooseNode(_ endpoint: WARPEndpoint) {
        guard !nodeSwitchingUnavailable else { return }
        let known = cache?.results.contains(where: { $0.endpoint == endpoint }) == true || endpoints.contains(endpoint)
        guard known else { return }
        nodeSwitchError = nil
        if scanning { preparationTask?.cancel(); scanning = false }
        if connected {
            if !automaticSelection && selected == endpoint { return }
            beginNodeSwitch(to: endpoint, automatic: false)
            return
        }
        automaticSelection = false; selected = endpoint
        UserDefaults.standard.set(endpoint.id, forKey: choiceKey)
    }

    private func beginNodeSwitch(to endpoint: WARPEndpoint, automatic: Bool) {
        guard let cache else {
            let msg: LocalizedText = "暂无可用节点缓存，请先刷新节点。"
            nodeSwitchError = msg.localized(in: settings.language)
            fail(WARPError.message(msg))
            return
        }
        let previous = runtimeState
        let candidates = automatic ? CachedNodeChoice.rankedEndpoints(in: cache, measurements: measurements) : [endpoint]
        switching = true
        switchingTargetID = endpoint.id
        nodeSwitchError = nil
        invalidateVerification()
        switchingTask = Task { [self] in
            defer {
                switching = false
                switchingTargetID = nil
                switchingTask = nil
                endBackgroundExecution()
                refreshStatus()
            }
            do {
                try await verifyCandidates(candidates, automatic: automatic)
                storeChoice(endpoint: selected, automatic: automatic)
            } catch {
                if let previous, !automatic, systemConnected {
                    do { try await verifyCandidates([previous.endpoint], automatic: previous.automatic) }
                    catch { stopUnverifiedConnection() }
                } else { stopUnverifiedConnection() }
                if !Task.isCancelled {
                    nodeSwitchError = error.localizedDescription
                    fail(error)
                }
            }
        }
    }

    private func beginProtocolSwitch(to kind: WARPProtocol, previousSettings: UserSettings) {
        guard !switching else { return }
        let running = effectiveSettings
        switching = true; invalidateVerification(); message = "正在检查 \(kind.label) 本地缓存"
        switchingTask = Task { [self] in
            var disconnectingForPreparation = false
            do {
                if let cached = try CachedTunnelTarget.load(kind: kind, running: running, latest: settings, accounts: accounts, caches: caches),
                   let choice = CachedNodeChoice.resolve(cached, stored: UserDefaults.standard.string(forKey: nodeChoiceKey(kind,
                    family: cached.addressFamily)), measurements: NodeMeasurementStore().load(for: cached)) {
                    let candidates = choice.automatic
                        ? CachedNodeChoice.rankedEndpoints(in: cached, measurements: NodeMeasurementStore().load(for: cached))
                        : [choice.endpoint]
                    try await verifyCandidates(candidates, automatic: choice.automatic)
                    cache = cached; apply(cached)
                    syncConnectionLatency()
                    storeChoice(endpoint: selected, automatic: choice.automatic)
                    progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: "已使用本地缓存热切换协议")
                    message = "已热切换至 \(kind.label)，VPN 保持连接"
                } else {
                    disconnectingForPreparation = true
                    message = "\(kind.label) 暂无有效缓存，正在断开 VPN，随后注册和优选"
                    try await DisconnectedPreparation.run(disconnect: { self.manager?.connection.stopVPNTunnel() },
                        waitUntilDisconnected: { try await self.waitUntilDisconnected() }, prepare: {
                            self.selected = WARPEndpoint.placeholder(for: self.settings)
                            self.cache = nil; self.endpoints = []; self.results = [:]; self.trace = ""; self.errorMessage = nil
                            self.switching = false; self.switchingTask = nil
                            self.startPreparation()
                        })
                    return
                }
            } catch {
                if !disconnectingForPreparation {
                    if runtimeState?.settings.protocolKey == settings.protocolKey { stopUnverifiedConnection() }
                    do {
                        try previousSettings.save(); settings = previousSettings
                        UserDefaults.standard.set(previousSettings.tunnelProtocol.rawValue, forKey: "selectedProtocol")
                    } catch { Diagnostics.record("switch preference rollback failed: \(error.localizedDescription)", process: "app") }
                }
                fail(error)
            }
            switching = false; switchingTask = nil
            endBackgroundExecution()
            refreshStatus()
        }
    }

    private func hotSwitch(to endpoint: WARPEndpoint, automatic: Bool, measurementCache: NodeCache? = nil,
        routing: TunnelSwitchRequest.RoutingUpdate? = nil) async throws -> ActiveTunnelState {
        guard systemConnected, let session = manager?.connection as? NETunnelProviderSession,
              let current = runtimeState else { throw WARPError.message("当前隧道不支持热切换，请重新连接一次。") }
        let request = TunnelSwitchRequest(id: UUID(), sessionID: current.sessionID, expectedRevision: current.revision,
            endpoint: endpoint, automatic: automatic, measurementCacheCreatedAt: measurementCache?.createdAt, routing: routing)
        do {
            let payload = try JSONEncoder().encode(request)
            let reply: TunnelSwitchReply
            if let data = try? await ProviderMessageClient.send(payload, timeout: 2.5, using: {
                try session.sendProviderMessage($0, responseHandler: $1)
            }), let decoded = try? JSONDecoder().decode(TunnelSwitchReply.self, from: data) {
                reply = decoded
            } else {
                // Fallback to App Group command channel when self-signed IPC returns nil.
                try TunnelSwitchCommandStore.shared.writeRequest(request)
                let deadline = ProcessInfo.processInfo.systemUptime + 15
                var fileReply: TunnelSwitchReply?
                while ProcessInfo.processInfo.systemUptime < deadline {
                    try Task.checkCancellation()
                    if let r = TunnelSwitchCommandStore.shared.loadReply(for: request.id) {
                        fileReply = r
                        break
                    }
                    guard [.connected, .reasserting].contains(session.status) else {
                        throw WARPError.message("VPN 已断开。")
                    }
                    try await Task.sleep(for: .milliseconds(150))
                }
                guard let resolved = fileReply else {
                    TunnelSwitchCommandStore.shared.removeRequest(id: request.id)
                    throw WARPError.message("隧道响应超时。")
                }
                reply = resolved
            }
            guard reply.requestID == request.id, reply.success, let state = reply.state, request.isConfirmed(by: state) else {
                throw WARPError.message(LocalizedText(reply.error ?? "无法确认热切换结果。"))
            }
            guard [.connected, .reasserting].contains(session.status) else { throw WARPError.message("VPN 已断开。") }
            Diagnostics.record("hot switch acknowledged session=\(state.sessionID) revision=\(state.revision) endpoint=\(state.endpoint.id) tunOpens=\(state.tunOpenCount)", process: "app")
            return state
        } catch {
            // A lost acknowledgement must not make the UI claim a node the provider is no longer using.
            if let state = try? await queryRuntime(session), state.sessionID == request.sessionID, systemConnected {
                if request.isConfirmed(by: state), [.connected, .reasserting].contains(session.status) { return state }
                acceptRuntime(state)
            } else if routing == nil { await stopTunnelDisablingOnDemand() }
            throw error
        }
    }

    private func queryRuntime(_ session: NETunnelProviderSession) async throws -> ActiveTunnelState {
        let data = try await ProviderMessageClient.send(Data("status".utf8), timeout: 5) { try session.sendProviderMessage($0, responseHandler: $1) }
        let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        guard let runtime = object?["runtime"] else { throw WARPError.message("无法读取运行中的隧道状态。") }
        return try JSONDecoder().decode(ActiveTunnelState.self, from: JSONSerialization.data(withJSONObject: runtime))
    }
    private func waitUntilDisconnected() async throws {
        let deadline = ProcessInfo.processInfo.systemUptime + 20
        while manager.map({ [.connected, .connecting, .reasserting, .disconnecting].contains($0.connection.status) }) == true {
            guard ProcessInfo.processInfo.systemUptime < deadline else { throw WARPError.message("VPN 尚未断开，暂未开始注册和优选。") }
            try await Task.sleep(for: .milliseconds(100))
        }
        refreshStatus()
    }
    private func nodeChoiceKey(_ kind: WARPProtocol, family: IPAddressFamily) -> String {
        "node-choice.\(kind.storageKey()):\(family.rawValue)"
    }
    private func storeChoice(endpoint: WARPEndpoint, automatic: Bool) {
        automaticSelection = automatic
        UserDefaults.standard.set(automatic ? "auto" : endpoint.id,
            forKey: nodeChoiceKey(endpoint.kind, family: endpoint.family ?? addressFamily))
    }
    private func acceptRuntime(_ state: ActiveTunnelState, preservingVerification: Bool = false) {
        guard state.endpoint.matches(state.settings) else { return }
        if runtimeState != state {
            if preservingVerification, verifiedRuntime != nil, verifiedRuntime == runtimeState,
               runtimeState?.sessionID == state.sessionID, runtimeState?.endpoint == state.endpoint { verifiedRuntime = state }
            else { clearConnectionVerification() }
        }
        runtimeState = state; runningSettings = state.settings; selected = state.endpoint; automaticSelection = state.automatic
    }
    private func invalidateVerification() { verificationID = UUID(); verifying = false; trace = "" }

    private func clearConnectionVerification() {
        verifiedRuntime = nil; connectionLocation = nil; connectionLatency = nil; connectedAt = nil
        stopTrafficPolling()
    }

    private func verifyCurrentTunnel() async throws -> LiveNodeProbe.Trace {
        guard systemConnected, let runtime = runtimeState else { throw WARPError.message("无法读取隧道状态。") }
        let trace = try await LiveNodeProbe.verify(settings: runtime.settings)
        try Task.checkCancellation()
        guard manager?.connection.status == .connected, runtimeState == runtime, !stoppingConnection else {
            throw WARPError.message("VPN 已断开。")
        }
        return trace
    }

    private func markConnected(_ trace: LiveNodeProbe.Trace) {
        verifiedRuntime = runtimeState
        connectionLocation = trace.location
        if let loc = trace.location { nodeLocations[selected.id] = loc }
        connectionLatency = trace.milliseconds
        connectedAt = manager?.connection.connectedDate ?? runtimeState?.startedAt ?? Date()
        message = "隧道已建立"
        autoProtocolAttempted.removeAll()
        Diagnostics.record("WARP verified endpoint=\(selected.id) delay=\(trace.milliseconds)ms", process: "app")
        scheduleRoutingSync()
        updateWatchdog()
        updateTrafficPolling()
    }

    private func verifyCandidates(_ candidates: [WARPEndpoint], automatic: Bool, startingConnection: Bool = false) async throws {
        clearConnectionVerification()
        defer { connectionProgress = nil }
        let attempts = Array(candidates.prefix(automatic ? 5 : 1))
        for (index, endpoint) in attempts.enumerated() {
            try Task.checkCancellation()
            guard !stoppingConnection else { break }
            let attempt: LocalizedText = "正在验证节点 \(index + 1)/\(attempts.count) · \(endpoint.address)"
            connectionProgress = attempt
            message = attempt
            do {
                if startingConnection, index == 0 {
                    try await waitForTunnel()
                } else if startingConnection, automatic, !systemConnected {
                    try await waitUntilDisconnected()
                    try await startTunnel(to: endpoint, automatic: true)
                    try await waitForTunnel()
                } else if runtimeState?.endpoint != endpoint || runtimeState?.automatic != automatic {
                    do {
                        acceptRuntime(try await hotSwitch(to: endpoint, automatic: automatic))
                    } catch {
                        guard startingConnection, automatic else { throw error }
                        await stopTunnelDisablingOnDemand()
                        try await waitUntilDisconnected()
                        try await startTunnel(to: endpoint, automatic: true)
                        try await waitForTunnel()
                    }
                }
                let trace = try await verifyCurrentTunnel()
                markConnected(trace)
                syncConnectionLatency()
                return
            } catch {
                try Task.checkCancellation()
                Diagnostics.record("WARP rejected endpoint=\(endpoint.id): \(error.localizedDescription)", process: "app")
            }
        }
        throw WARPError.message("尝试的节点均未通过 WARP 连通验证。")
    }

    private func stopTunnelDisablingOnDemand() async {
        guard let manager else { return }
        if manager.isOnDemandEnabled {
            manager.isOnDemandEnabled = false
            manager.onDemandRules = nil
            try? await manager.saveToPreferences()
        }
        manager.connection.stopVPNTunnel()
    }

    private func stopUnverifiedConnection() {
        stoppingConnection = true
        watchdog.stop()
        connectionProgress = nil
        clearConnectionVerification()
        guard let manager else { return }
        if manager.isOnDemandEnabled {
            manager.isOnDemandEnabled = false
            manager.onDemandRules = nil
            Task { @MainActor in
                try? await manager.saveToPreferences()
                manager.connection.stopVPNTunnel()
            }
        } else {
            manager.connection.stopVPNTunnel()
        }
    }

    private func verifyRestoredTunnel() {
        guard hasLoadedVPNStatus, systemConnected, !connected, !switching, !measuring, !stoppingConnection, connectionTask == nil,
              let runtime = runtimeState else { return }
        connectionTask = Task { [self] in
            defer { connectionTask = nil; endBackgroundExecution() }
            do {
                // Nudge PacketTunnel to rebuild UDP socket & handshake after device sleep/wake.
                if let session = manager?.connection as? NETunnelProviderSession {
                    _ = try? await ProviderMessageClient.send(Data("wake".utf8), timeout: 2) {
                        try session.sendProviderMessage($0, responseHandler: $1)
                    }
                    try? await Task.sleep(for: .milliseconds(450))
                }
                let cached = try CachedTunnelTarget.load(kind: runtime.endpoint.kind, running: runtime.settings, latest: settings,
                                                         accounts: accounts, caches: caches)
                // Retry current endpoint once in case iOS Wi-Fi is still re-associating right after unlock.
                var candidates = [runtime.endpoint, runtime.endpoint]
                if runtime.automatic, let cached {
                    candidates += CachedNodeChoice.rankedEndpoints(in: cached, measurements: NodeMeasurementStore().load(for: cached))
                        .filter { $0 != runtime.endpoint }
                }
                try await verifyCandidates(candidates, automatic: runtime.automatic)
                storeChoice(endpoint: selected, automatic: runtime.automatic)
            } catch {
                if !Task.isCancelled { stopUnverifiedConnection(); fail(error) }
            }
        }
    }

    func nodeName(_ endpoint: WARPEndpoint) -> String {
        let index = endpoints.firstIndex(of: endpoint).map { $0 + 1 } ?? 1
        return "\(endpoint.kind.label)\(String(format: "%02d", index))"
    }
    var automaticEndpoint: WARPEndpoint {
        if active, displayAutomatic { return displaySelected }
        return cache.flatMap { preferredNode(in: $0) } ?? displaySelected
    }
    func latency(for endpoint: WARPEndpoint) -> Int? {
        if connected, endpoint == selected, let connectionLatency { return connectionLatency }
        return measurements[endpoint.id]?.latencyMS ?? results[endpoint.id]?.median.map(Int.init)
    }

    private func syncConnectionLatency() {
        guard let cache, let connectionLatency, cache.results.contains(where: { $0.endpoint == selected }) else { return }
        let existing = measurements[selected.id]
        measurements[selected.id] = NodeMeasurement(
            latencyMS: connectionLatency,
            exitCountry: connectionLocation?.country ?? existing?.exitCountry,
            exitColo: connectionLocation?.colo ?? existing?.exitColo,
            exitIP: connectionLocation?.ip ?? existing?.exitIP
        )
        do { try NodeMeasurementStore().save(measurements, for: cache) }
        catch { Diagnostics.record("could not save connected node latency: \(error.localizedDescription)", process: "app") }
    }
    private func preferredNode(in cache: NodeCache) -> WARPEndpoint? {
        CachedNodeChoice.resolve(cache, stored: "auto", measurements: measurements)?.endpoint
    }

    func measureCurrentNodeLatency() async {
        guard connected, !measuring, !switching else { return }
        let target = selected
        measuring = true
        testingNodeIDs = [target.id]
        defer { testingNodeIDs.remove(target.id); measuring = false }
        do {
            let trace = try await verifyCurrentTunnel()
            connectionLocation = trace.location
            if let loc = trace.location { nodeLocations[target.id] = loc }
            connectionLatency = trace.milliseconds
            syncConnectionLatency()
        } catch {
            Diagnostics.record("live latency check failed: \(error.localizedDescription)", process: "app")
        }
    }

    func resetIdentity() {
        if active { disconnect() }
        preparationTask?.cancel()
        measurementTask?.cancel()
        switchingTask?.cancel()
        generation = UUID()
        scanning = false
        resumablePreparation = false
        autoProtocolAttempted.removeAll()
        try? accounts.deleteAll()
        if let container = try? WARPConfiguration.container() {
            for sub in ["node-cache", "optimization-checkpoints"] {
                try? FileManager.default.removeItem(at: container.appendingPathComponent(sub))
            }
        }
        cache = nil
        endpoints = []
        results = [:]
        measurements = [:]
        selected = WARPEndpoint.placeholder(for: settings)
        message = "已重置设备身份，正在重新准备线路"
        startPreparation(force: true)
    }

    var canRefreshFromNodePicker: Bool {
        guard initialized, !switching, !measuring, !scanning, !disconnectingForOptimization else { return false }
        if active { return connected && canTestCachedNodes }
        return canOptimize
    }

    /// Option A node-picker refresh:
    /// - Connected: hot-tests all cached nodes without disconnecting; switches only if a node has strictly lower latency.
    /// - Disconnected: runs a full fresh optimization round; switches only if the new best node beats the current node's latency, otherwise keeps the current node.
    func refreshFromNodePicker() {
        guard canRefreshFromNodePicker else { return }
        nodeSwitchError = nil
        nodeRefreshNotice = nil
        if connected {
            testCachedNodes(switchIfLower: true)
            return
        }
        if let currentLat = latency(for: selected), currentLat > 0 {
            pendingRefreshBenchmark = RefreshBenchmark(
                endpoint: selected,
                latencyMS: currentLat,
                probeResult: probeResult(for: selected),
                measurement: measurements[selected.id]
            )
        } else {
            pendingRefreshBenchmark = nil
        }
        startPreparation(force: true)
    }

    func testCachedNodes(switchIfLower: Bool = false) {
        if measuring { measurementTask?.cancel(); return }
        guard canTestCachedNodes, let cached = cache, let account = try? accounts.load(selected.kind) else { return }
        let original = CachedNodeChoice(endpoint: selected, automatic: automaticSelection)
        let liveSession = connected ? runtimeState?.sessionID : nil
        let configuration = effectiveSettings
        measurementOrigin = original
        measuring = true; errorMessage = nil
        measurementTask = Task { [self] in
            defer {
                testingNodeIDs.removeAll(); measuring = false; measurementOrigin = nil; measurementTask = nil
                endBackgroundExecution()
            }
            do {
                if liveSession != nil {
                    // Connected: probe all cached nodes concurrently via Rust BoringTun UDP bound to the physical interface,
                    // avoiding iOS VPN default-route tunneling (-1 timeouts) while keeping the active VPN untouched.
                    let allNodes = cached.results.map(\.endpoint)
                    await self.showLatencyWave(allNodes)
                    let matches = try await FastHandshakeScreener.screen(
                        endpoints: allNodes,
                        account: account,
                        timeout: 2.5,
                        maxWinners: allNodes.count,
                        bindInterface: currentPhysicalInterface
                    )
                    let rttByID = Dictionary(uniqueKeysWithValues: matches.map { ($0.endpoint.id, $0.rttMS) })
                    for ep in allNodes {
                        try await self.recordLatency(endpoint: ep, delay: rttByID[ep.id] ?? -1, location: nil, cache: cached)
                    }
                } else {
                    try await EndpointProbe.measureLatency(nodes: cached.results.map(\.endpoint), account: account, settings: configuration,
                        started: { wave in await self.showLatencyWave(wave) },
                        measured: { endpoint, delay, location in try await self.recordLatency(endpoint: endpoint, delay: delay, location: location, cache: cached) })
                }
                message = "延迟测试完成"
            } catch {
                message = Task.isCancelled ? "测试已停止" : LocalizedText(error.localizedDescription)
                Diagnostics.record("cached latency stopped: \(error.localizedDescription)", process: "app")
            }
            if let liveSession, runtimeState?.sessionID == liveSession, systemConnected, !stoppingConnection, switchIfLower {
                let baselineMS: Int? = {
                    if let m = self.measurements[original.endpoint.id]?.latencyMS, m > 0 { return m }
                    if let med = cached.results.first(where: { $0.endpoint == original.endpoint })?.median, med > 0 { return Int(med) }
                    return nil
                }()
                let bestCandidate: (endpoint: WARPEndpoint, delay: Int)? = cached.results.compactMap { res in
                    guard let ms = self.measurements[res.endpoint.id]?.latencyMS, ms > 0 else { return nil }
                    return (res.endpoint, ms)
                }.min(by: { $0.delay < $1.delay })

                if let best = bestCandidate,
                   best.endpoint != original.endpoint,
                   baselineMS == nil || best.delay < baselineMS! {
                    do {
                        let state = try await self.hotSwitch(to: best.endpoint, automatic: original.automatic, measurementCache: cached)
                        self.acceptRuntime(state, preservingVerification: false)
                        let trace = try await self.verifyCurrentTunnel()
                        self.markConnected(trace)
                        self.syncConnectionLatency()
                        if !original.automatic {
                            self.storeChoice(endpoint: best.endpoint, automatic: false)
                        }
                        let notice = baselineMS.map { "已无感切换更低延迟节点 · \(best.delay) ms（原 \($0) ms）" }
                            ?? "已无感切换更低延迟节点 · \(best.delay) ms"
                        self.nodeRefreshNotice = notice
                        self.message = LocalizedText(notice)
                    } catch {
                        // Never tear down a working VPN just because an opportunistic switch failed.
                        self.nodeRefreshNotice = "测速已完成（VPN 保持原节点连接）"
                        self.message = "测速已完成（VPN 保持原节点连接）"
                    }
                } else {
                    let notice = baselineMS.map { "当前节点已是最低延迟，保持不变（\($0) ms）" }
                        ?? "当前节点已是最低延迟，保持不变"
                    self.nodeRefreshNotice = notice
                    self.message = LocalizedText(notice)
                }
            } else if !active, original.automatic, let first = preferredNode(in: cached) {
                selected = first
            }
        }
    }

    private func showLatencyWave(_ endpoints: [WARPEndpoint]) {
        testingNodeIDs = Set(endpoints.map(\.id))
        message = "延迟测试"
    }
    private func recordLatency(endpoint: WARPEndpoint, delay: Int, location: ConnectionLocation? = nil, cache: NodeCache) throws {
        try Task.checkCancellation()
        testingNodeIDs.remove(endpoint.id)
        if let location { nodeLocations[endpoint.id] = location }
        let existing = measurements[endpoint.id]
        measurements[endpoint.id] = NodeMeasurement(
            latencyMS: delay,
            exitCountry: location?.country ?? existing?.exitCountry,
            exitColo: location?.colo ?? existing?.exitColo,
            exitIP: location?.ip ?? existing?.exitIP
        )
        try NodeMeasurementStore().save(measurements, for: cache)
        Diagnostics.record("cached latency \(endpoint.id) value=\(delay)", process: "app")
    }

    func location(for endpoint: WARPEndpoint) -> ConnectionLocation? {
        if connected && displaySelected == endpoint, let connectionLocation {
            return connectionLocation
        }
        if let live = nodeLocations[endpoint.id] {
            return live
        }
        if let m = measurements[endpoint.id], let country = m.exitCountry, let colo = m.exitColo {
            return ConnectionLocation(country: country, colo: colo, ip: m.exitIP)
        }
        if let pr = probeResult(for: endpoint), let country = pr.exitCountry, let colo = pr.exitColo {
            return ConnectionLocation(country: country, colo: colo, ip: pr.exitIP)
        }
        return nil
    }

    func cachedExportCount(kind: WARPProtocol, family: IPAddressFamily) throws -> Int {
        guard offlineSettingsRoot == nil else { return 0 }
        return try NodeExportService(accounts: accounts, caches: caches).count(kind: kind, family: family)
    }
    func exportCachedNodes(kind: WARPProtocol, family: IPAddressFamily, format: NodeExportFormat) throws -> NodeExportPayload {
        guard kind == settings.tunnelProtocol else { throw WARPError.message("请先在设置中选择需要导出的协议。") }
        return try NodeExportService(accounts: accounts, caches: caches).export(kind: kind, family: family, format: format,
            mtu: settings.effectiveMTU)
    }

    private func refreshStatus() {
        let old = status
        let wasActive = active
        status = manager?.connection.status ?? .invalid
        if !wasActive && active {
            hideOptimizationStatus = true
            completedOptimizationStage = nil
            measurementTask?.cancel()
        }
        if !systemConnected { clearConnectionVerification() }
        if active, !switching, let config = (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
           let endpoint = WARPEndpoint.fromProviderConfiguration(config) {
            if let id = (config["sessionID"] as? String).flatMap(UUID.init(uuidString:)),
               let state = try? ActiveTunnelStore().load(), state.sessionID == id {
                if stoppingConnection && status == .connected && runtimeState?.sessionID != state.sessionID {
                    stoppingConnection = false
                }
                acceptRuntime(state)
            } else if runtimeState == nil {
                selected = endpoint
                automaticSelection = config["automatic"] as? Bool ?? true
                if let data = config["settings"] as? Data, let value = try? JSONDecoder().decode(UserSettings.self, from: data) { runningSettings = value }
                else {
                    var legacy = UserSettings(); legacy.tunnelProtocol = endpoint.kind
                    legacy.addressFamily = IPAddressFamily(rawValue: config["family"] as? String ?? "ipv4") ?? .ipv4
                    runningSettings = legacy
                }
            }
        }
        if !active {
            watchdog.stop()
            stopTrafficPolling()
            runningSettings = nil; runtimeState = nil
            stoppingConnection = false
            if connectionTask == nil && (selected.kind != settings.tunnelProtocol
                || selected.family != settings.connectionSettings.addressFamily && old != status) {
                selected = WARPEndpoint.placeholder(for: settings)
            }
        }
        if old != status {
            Diagnostics.record("VPN status=\(statusLabel)", process: "app")
            if [.invalid, .disconnected].contains(status) {
                trace = ""
                if foreground && !switching && connectionTask == nil && !authorizingVPN { startPreparation() }
            }
        }
        verifyRestoredTunnel()
        resumeRoutingSync()
        discardRetiredRoutingRules()
    }

    private func startPreparation(force requestedForce: Bool = false, allowOptimization: Bool = true, allowWhileConnected: Bool = false) {
        guard initialized, foreground || !allowOptimization, connectionTask == nil, !switching, !measuring, !disconnectingForOptimization else { return }
        let kind = selected.kind
        let family = addressFamily
        let configuration = effectiveSettings
        if active && !allowWhileConnected {
            do {
                cache = try caches.load(for: configuration)
                if let cache {
                    apply(cache)
                    if cacheIsFresh { progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: "节点缓存有效") }
                }
                if !cacheIsFresh { message = "当前 VPN 正在运行，断开后会自动注册并更新节点" }
            } catch { fail(error) }
            return
        }
        let force = requestedForce || restartOptimizationAfterDisconnect
        restartOptimizationAfterDisconnect = false
        if settings.protocolPreference == .auto {
            startDualProtocolPreparation(force: force, allowOptimization: allowOptimization)
            return
        }
        if scanning, taskPreference == settings.protocolPreference, taskKind == kind, taskFamily == family,
           taskFingerprint == configuration.measurementFingerprint, taskCacheLifetime == configuration.cacheLifetime,
           preparationTask?.isCancelled == false, !force { return }
        let pending: OptimizationCheckpoint?
        do { pending = force ? nil : try pendingCheckpoint(kind: kind, settings: configuration) }
        catch { fail(error); return }
        // A valid cache is already ready. Never publish .initial just to rediscover it asynchronously:
        // foregrounding and normal disconnects would briefly animate the green bar back to zero.
        if !force, pending == nil || !allowOptimization {
            do {
                if let account = try accounts.load(kind), let saved = try caches.load(for: configuration),
                   saved.isValid(for: account, now: Date(), family: family, settings: configuration) {
                    preparationTask?.cancel(); generation = UUID()
                    cache = saved; apply(saved)
                    scanning = false; resumablePreparation = false
                    progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: "节点缓存有效")
                    message = "节点缓存有效"
                    if allowOptimization { try checkpoints.remove(for: configuration) }
                    return
                }
            } catch { fail(error); return }
        }
        guard allowOptimization else { return }
        if (force && !connected) || cache?.kind != kind || cache?.addressFamily != family {
            if !connected { cache = nil; results = [:]; endpoints = [] }
        }
        let previous = preparationTask
        previous?.cancel()
        pendingAutoConnect = nil
        let ticket = UUID(); generation = ticket; taskPreference = settings.protocolPreference; taskKind = kind; taskFamily = family; taskFingerprint = configuration.measurementFingerprint
        taskCacheLifetime = configuration.cacheLifetime
        optimizationCompletedAt = nil
        completedOptimizationStage = nil
        hideOptimizationStatus = false
        scanning = true
        resumablePreparation = pending != nil
        progress = pending?.progress ?? .initial
        message = pending.map { "继续上次优选 · 已保留 \($0.cursor) 轮初筛、\($0.completed.count) 个节点的质量复测" }
            ?? "正在检查 \(kind.label) · \(family.label) 注册与\(configuration.cacheDurationText)缓存"
        preparationTask = Task { [self] in
            // The SDK owns process-global state. A protocol switch must await teardown first.
            await previous?.value
            guard generation == ticket else { return }
            if Task.isCancelled { scanning = false; return }
            do {
                let preparation = NodePreparation(accounts: accounts, caches: caches,
                    registration: WARPRegistration(), optimizer: MihomoOptimizer(family: family, settings: configuration, checkpoints: checkpoints, userInitiated: force),
                    family: family, settings: configuration, checkpoints: checkpoints)
                let ready = try await preparation.prepare(kind: kind, force: force) { [weak self] update in
                    await self?.receive(update, ticket: ticket, kind: kind)
                }
                try Task.checkCancellation()
                guard generation == ticket, selected.kind == kind, addressFamily == family else { return }
                cache = ready.cache
                resumablePreparation = false
                apply(ready.cache)
                if !ready.reusedCache {
                    optimizationCompletedAt = Date()
                    if settings.autoConnectAfterOptimization { pendingAutoConnect = ticket }
                }
                if connected {
                    if let currentEP = runtimeState?.endpoint { selected = currentEP }
                    message = "新缓存已就绪（VPN 保持连接），可在选择线路中切换"
                } else {
                    message = ready.reusedCache ? "已使用 \(kind.label) 节点缓存，无需重复注册或优选（\(family.label)）" : "\(kind.label) · \(family.label) 优选完成，缓存\(configuration.cacheDurationText)"
                }
                Diagnostics.record("cache \(ready.reusedCache ? "hit" : "saved") protocol=\(kind.rawValue) family=\(family.rawValue)", process: "app")
                applyRefreshBenchmarkIfNeeded(family: family, configuration: configuration)
            } catch {
                guard generation == ticket else { return }
                if Task.isCancelled || error is CancellationError {
                    message = "已暂停，已完成的探测已保存；回来后会继续优选"
                    progress = progress.stopped(failed: false, detail: message)
                }
                else if error is EndpointProbe.BudgetReached {
                    message = "本轮优选时间已到，已保存进度，可继续优选。"
                    progress = progress.stopped(failed: false, detail: message)
                } else if settings.protocolPreference == .auto, let fallback = nextAutoProtocol(after: kind) {
                    autoProtocolAttempted.insert(kind)
                    Diagnostics.record("auto protocol fallback \(kind.rawValue) -> \(fallback.rawValue)", process: "app")
                    var updated = settings
                    updated.tunnelProtocol = fallback
                    if (try? applySettings(updated)) != nil, generation != ticket { return }
                    fail(error)
                } else { fail(error) }
                resumablePreparation = (try? pendingCheckpoint(kind: kind, settings: configuration)) != nil
            }
            guard generation == ticket else { return }
            scanning = false
            endBackgroundExecution()
            await connectAfterOptimizationIfReady()
        }
    }

    private func receive(_ update: PreparationUpdate, ticket: UUID, kind: WARPProtocol) {
        guard generation == ticket, selected.kind == kind else { return }
        switch update {
        case .status(let text): message = text
        case .progress(let value):
            if value.stage == .ready, progress.stage == .finalizing {
                completedOptimizationStage = progress
            }
            progress = value; message = value.detail
        case .sample(let result):
            resumablePreparation = true
            if !foreground { Diagnostics.record("background measurement saved endpoint=\(result.endpoint.id) rounds=\(result.samples.count)", process: "app") }
            // While VPN is connected, keep the live node list stable during background scan until the new cache commits.
            guard !connected else { return }
            results[result.endpoint.id] = result
            let cap = effectiveSettings.strength.cacheSize
            let ranked = Array(results.values.filter { $0.endpoint.kind == kind }.sorted(by: ProbeResult.isBetter).prefix(cap))
            endpoints = ranked.map(\.endpoint)
            // Fast-First: unlock in-memory connection immediately once the first verified node is ready,
            // without exceeding the final cacheSize cap so node count never inflates then drops.
            if let account = try? accounts.load(kind),
               let interim = try? NodeCache(account: account, results: ranked, now: Date(), family: addressFamily, settings: effectiveSettings) {
                cache = interim
                if automaticSelection, let best = endpoints.first { selected = best }
            }
        }
    }

    private func startDualProtocolPreparation(force: Bool, allowOptimization: Bool) {
        let family = addressFamily
        let configuration = effectiveSettings
        let dualOrder: [WARPProtocol] = (selected.kind == .wg) ? [.wg, .awg] : [.awg, .wg]

        if scanning, taskPreference == .auto, taskFamily == family,
           taskFingerprint == configuration.measurementFingerprint, taskCacheLifetime == configuration.cacheLifetime,
           preparationTask?.isCancelled == false, !force { return }

        let protocolsToPrepare: [WARPProtocol]
        if force {
            protocolsToPrepare = dualOrder
        } else {
            protocolsToPrepare = dualOrder.filter { kind in
                let config = configuration.forProtocol(kind).connectionSettings
                let hasPending = (try? pendingCheckpoint(kind: kind, settings: config)) != nil
                return hasPending || !hasValidCache(for: kind, family: family, settings: configuration)
            }
        }

        // Both AWG and WG already have valid caches — pick the lower-latency protocol immediately.
        if !force, protocolsToPrepare.isEmpty || !allowOptimization {
            let winner = bestCachedProtocol(family: family)
            let winnerConfig = configuration.forProtocol(winner).connectionSettings
            if let account = try? accounts.load(winner),
               let saved = try? caches.load(for: winnerConfig),
               saved.isValid(for: account, now: Date(), family: family, settings: winnerConfig) {
                preparationTask?.cancel(); generation = UUID()
                if settings.tunnelProtocol != winner {
                    settings.tunnelProtocol = winner
                    try? settings.save(root: offlineSettingsRoot)
                    if offlineSettingsRoot == nil { UserDefaults.standard.set(winner.rawValue, forKey: "selectedProtocol") }
                }
                if selected.kind != winner { selected = WARPEndpoint.placeholder(for: settings) }
                cache = saved; apply(saved)
                scanning = false; resumablePreparation = false
                if allowOptimization {
                    for kind in WARPProtocol.allCases {
                        try? checkpoints.remove(for: configuration.forProtocol(kind).connectionSettings)
                    }
                }
                let detail = dualComparisonSummary(winner: winner, family: family, failed: [])
                progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: detail)
                message = detail
                return
            }
        }

        guard allowOptimization else { return }

        // If one protocol already has a valid cache (single-sided supplement), load it immediately
        // so the user keeps ready nodes and can connect without waiting for the second protocol.
        var preloadedKind: WARPProtocol? = nil
        if !force, let readyKind = dualOrder.first(where: { !protocolsToPrepare.contains($0) }),
           hasValidCache(for: readyKind, family: family, settings: configuration) {
            let readyConfig = configuration.forProtocol(readyKind).connectionSettings
            if let saved = try? caches.load(for: readyConfig) {
                if settings.tunnelProtocol != readyKind {
                    settings.tunnelProtocol = readyKind
                    try? settings.save(root: offlineSettingsRoot)
                    if offlineSettingsRoot == nil { UserDefaults.standard.set(readyKind.rawValue, forKey: "selectedProtocol") }
                }
                if selected.kind != readyKind { selected = WARPEndpoint.placeholder(for: settings) }
                cache = saved; apply(saved)
                preloadedKind = readyKind
            }
        } else if force && !connected {
            cache = nil; results = [:]; endpoints = []
        }

        let previous = preparationTask
        previous?.cancel()
        pendingAutoConnect = nil
        let ticket = UUID()
        generation = ticket
        taskPreference = .auto
        taskKind = protocolsToPrepare.first ?? selected.kind
        taskFamily = family
        taskFingerprint = configuration.measurementFingerprint
        taskCacheLifetime = configuration.cacheLifetime
        optimizationCompletedAt = nil
        completedOptimizationStage = nil
        hideOptimizationStatus = false
        scanning = true
        resumablePreparation = protocolsToPrepare.contains {
            (try? pendingCheckpoint(kind: $0, settings: configuration.forProtocol($0).connectionSettings)) != nil
        }
        progress = .initial
        if protocolsToPrepare.count == 2 {
            message = "自动模式 · 正在依次优选 AWG 与 WG 线路"
        } else if let missing = protocolsToPrepare.first {
            message = "自动模式 · 正在补测 \(missing.label) 线路以对比延迟"
        }

        preparationTask = Task { [self] in
            await previous?.value
            guard generation == ticket else { return }
            if Task.isCancelled { scanning = false; return }

            var failedProtocols: [WARPProtocol] = []
            var lastError: Error?
            var cancelledOrBudget = false

            for (idx, stepKind) in protocolsToPrepare.enumerated() {
                if Task.isCancelled || generation != ticket { cancelledOrBudget = true; break }
                let stepConfig = configuration.forProtocol(stepKind).connectionSettings
                do {
                    let preparation = NodePreparation(
                        accounts: accounts,
                        caches: caches,
                        registration: WARPRegistration(),
                        optimizer: MihomoOptimizer(family: family, settings: stepConfig, checkpoints: checkpoints, userInitiated: force),
                        family: family,
                        settings: stepConfig,
                        checkpoints: checkpoints
                    )
                    let ready = try await preparation.prepare(kind: stepKind, force: force) { [weak self] update in
                        await self?.receiveDualUpdate(update, ticket: ticket, kind: stepKind, stepIndex: idx, totalSteps: protocolsToPrepare.count)
                    }
                    try Task.checkCancellation()
                    guard generation == ticket, addressFamily == family else { cancelledOrBudget = true; break }
                    // Fast-First: if no cache is shown yet (e.g. step 1 of 2 finished), expose it immediately
                    // so the user can connect even while step 2 probes the second protocol.
                    if cache == nil || cache?.kind == stepKind {
                        if settings.tunnelProtocol != stepKind {
                            settings.tunnelProtocol = stepKind
                            try? settings.save(root: offlineSettingsRoot)
                        }
                        if selected.kind != stepKind { selected = WARPEndpoint.placeholder(for: settings) }
                        cache = ready.cache
                        apply(ready.cache)
                    }
                    Diagnostics.record("dual-auto step=\(idx + 1)/\(protocolsToPrepare.count) protocol=\(stepKind.rawValue) cache=\(ready.reusedCache ? "hit" : "saved")", process: "app")
                } catch {
                    guard generation == ticket else { cancelledOrBudget = true; break }
                    if Task.isCancelled || error is CancellationError {
                        message = "已暂停，已完成的探测已保存；回来后会继续优选"
                        progress = progress.stopped(failed: false, detail: message)
                        cancelledOrBudget = true
                        break
                    }
                    if error is EndpointProbe.BudgetReached {
                        message = "本轮优选时间已到，已保存进度，可继续优选。"
                        progress = progress.stopped(failed: false, detail: message)
                        cancelledOrBudget = true
                        break
                    }
                    failedProtocols.append(stepKind)
                    lastError = error
                    Diagnostics.record("dual-auto protocol=\(stepKind.rawValue) failed: \(error.localizedDescription)", process: "app")
                }
            }

            guard generation == ticket else { return }
            if cancelledOrBudget {
                resumablePreparation = protocolsToPrepare.contains {
                    (try? pendingCheckpoint(kind: $0, settings: configuration.forProtocol($0).connectionSettings)) != nil
                }
                scanning = false
                endBackgroundExecution()
                return
            }

            let validKinds = [WARPProtocol.awg, .wg].filter {
                hasValidCache(for: $0, family: family, settings: configuration)
            }
            if validKinds.isEmpty {
                fail(lastError ?? WARPError.message("AWG 与 WG 均未找到可用节点，请检查网络后重试。"))
                resumablePreparation = protocolsToPrepare.contains {
                    (try? pendingCheckpoint(kind: $0, settings: configuration.forProtocol($0).connectionSettings)) != nil
                }
            } else {
                let winner: WARPProtocol
                if validKinds.count == 2 {
                    winner = bestCachedProtocol(family: family)
                } else {
                    winner = validKinds[0]
                }
                let winnerConfig = configuration.forProtocol(winner).connectionSettings
                if settings.tunnelProtocol != winner {
                    settings.tunnelProtocol = winner
                    try? settings.save(root: offlineSettingsRoot)
                    if offlineSettingsRoot == nil { UserDefaults.standard.set(winner.rawValue, forKey: "selectedProtocol") }
                }
                if selected.kind != winner { selected = WARPEndpoint.placeholder(for: settings) }
                if let winnerCache = try? caches.load(for: winnerConfig) {
                    cache = winnerCache
                    apply(winnerCache)
                }
                resumablePreparation = false
                optimizationCompletedAt = Date()
                if settings.autoConnectAfterOptimization && preloadedKind == nil {
                    pendingAutoConnect = ticket
                }
                let summary = dualComparisonSummary(winner: winner, family: family, failed: failedProtocols)
                message = summary
                progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: summary)
                Diagnostics.record("dual-auto adjudicated winner=\(winner.rawValue) failed=\(failedProtocols.map(\.rawValue).joined(separator: ","))", process: "app")
                applyRefreshBenchmarkIfNeeded(family: family, configuration: configuration)
            }

            scanning = false
            endBackgroundExecution()
            await connectAfterOptimizationIfReady()
        }
    }

    private func receiveDualUpdate(_ update: PreparationUpdate, ticket: UUID, kind: WARPProtocol, stepIndex: Int, totalSteps: Int) {
        guard generation == ticket else { return }
        switch update {
        case .status(let text):
            message = totalSteps > 1 ? "[\(stepIndex + 1)/\(totalSteps)] \(kind.label) · \(text)" : "\(kind.label) · \(text)"
        case .progress(let value):
            let scaledFraction = (Double(stepIndex) + value.fraction) / Double(max(1, totalSteps))
            let stepTitle: LocalizedText = totalSteps > 1
                ? "[\(stepIndex + 1)/\(totalSteps)] \(kind.label) · \(value.title)"
                : "\(kind.label) · \(value.title)"
            let adjusted = PreparationProgress(
                stage: (stepIndex + 1 < totalSteps && value.stage == .ready) ? .finalizing : value.stage,
                fraction: min(0.99, scaledFraction),
                title: stepTitle,
                detail: value.detail,
                substep: value.substep,
                substepTotal: value.substepTotal,
                substepLabel: value.substepLabel,
                steps: value.steps
            )
            progress = adjusted
            message = value.detail
        case .sample(let result):
            resumablePreparation = true
            if !foreground { Diagnostics.record("background measurement saved endpoint=\(result.endpoint.id) rounds=\(result.samples.count)", process: "app") }
            // Keep Fast-First unlock for the first protocol when no cache is loaded yet,
            // without wiping an already-ready sibling cache during step 2 / single-sided supplement.
            guard cache == nil || cache?.kind == kind else { return }
            if settings.tunnelProtocol != kind {
                settings.tunnelProtocol = kind
                try? settings.save(root: offlineSettingsRoot)
            }
            if selected.kind != kind { selected = WARPEndpoint.placeholder(for: settings) }
            results[result.endpoint.id] = result
            endpoints = results.values.filter { $0.endpoint.kind == kind }.sorted(by: ProbeResult.isBetter).map(\.endpoint)
            if let account = try? accounts.load(kind),
               let interim = try? NodeCache(account: account, results: Array(results.values), now: Date(), family: addressFamily, settings: effectiveSettings.forProtocol(kind)) {
                cache = interim
                if automaticSelection, let best = endpoints.first { selected = best }
            }
        }
    }

    private func dualComparisonSummary(winner: WARPProtocol, family: IPAddressFamily, failed: [WARPProtocol]) -> LocalizedText {
        let awgLat = lowestLatency(for: .awg, family: family)
        let wgLat = lowestLatency(for: .wg, family: family)
        if let a = awgLat, let w = wgLat {
            if winner == .wg {
                return "双协议择优完成 · WG \(w) ms 优于 AWG \(a) ms"
            } else if a == w {
                return "双协议择优完成 · AWG \(a) ms（与 WG 持平）"
            } else {
                return "双协议择优完成 · AWG \(a) ms 优于 WG \(w) ms"
            }
        }
        if let failedKind = failed.first, failedKind != winner {
            return "\(winner.label) 已就绪（\(failedKind.label) 当前网络不可用，已自动跳过）"
        }
        return "\(winner.label) 线路已就绪"
    }

    private func applyRefreshBenchmarkIfNeeded(family: IPAddressFamily, configuration: UserSettings) {
        guard let benchmark = pendingRefreshBenchmark else { return }
        pendingRefreshBenchmark = nil

        let candidateEndpoint = (cache.flatMap { preferredNode(in: $0) }) ?? endpoints.first ?? selected
        let candidateLatency = latency(for: candidateEndpoint)

        if let newLat = candidateLatency, newLat > 0, newLat < benchmark.latencyMS {
            selected = candidateEndpoint
            if !automaticSelection {
                storeChoice(endpoint: candidateEndpoint, automatic: false)
            }
            let notice = "已切换更低延迟节点 · \(newLat) ms（原 \(benchmark.latencyMS) ms）"
            nodeRefreshNotice = notice
            message = LocalizedText(notice)
            progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: LocalizedText(notice))
            return
        }

        // No newly probed node beat the benchmark latency — preserve the previous node.
        let keepKind = benchmark.endpoint.kind
        let keepConfig = configuration.forProtocol(keepKind).connectionSettings
        if settings.tunnelProtocol != keepKind {
            settings.tunnelProtocol = keepKind
            try? settings.save(root: offlineSettingsRoot)
            if offlineSettingsRoot == nil { UserDefaults.standard.set(keepKind.rawValue, forKey: "selectedProtocol") }
        }
        if selected.kind != keepKind { selected = WARPEndpoint.placeholder(for: settings) }
        if let existingCache = try? caches.load(for: keepConfig) {
            if !existingCache.results.contains(where: { $0.endpoint == benchmark.endpoint }),
               let savedProbe = benchmark.probeResult,
               let account = try? accounts.load(keepKind),
               let merged = try? NodeCache(
                   account: account,
                   results: [savedProbe] + existingCache.results,
                   now: Date(),
                   family: family,
                   settings: keepConfig,
                   previous: existingCache
               ) {
                try? caches.save(merged)
                cache = merged
                apply(merged)
            } else {
                cache = existingCache
                apply(existingCache)
            }
        }
        if let savedMeasurement = benchmark.measurement {
            measurements[benchmark.endpoint.id] = savedMeasurement
        }
        selected = benchmark.endpoint
        if !automaticSelection {
            storeChoice(endpoint: benchmark.endpoint, automatic: false)
        }
        let notice = "当前节点已是最低延迟，保持不变（\(benchmark.latencyMS) ms）"
        nodeRefreshNotice = notice
        message = LocalizedText(notice)
        progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: LocalizedText(notice))
    }

    private func pendingCheckpoint(kind: WARPProtocol, settings: UserSettings) throws -> OptimizationCheckpoint? {
        try Self.pendingCheckpoint(kind: kind, settings: settings, accounts: accounts, caches: caches, checkpoints: checkpoints)
    }

    private nonisolated static func pendingCheckpoint(kind: WARPProtocol, settings: UserSettings, accounts: KeychainAccountStore,
                                                      caches: NodeCacheStore, checkpoints: OptimizationCheckpointStore) throws -> OptimizationCheckpoint? {
        guard let account = try accounts.load(kind), let saved = try checkpoints.load(for: settings),
              saved.isValid(account: account, settings: settings, now: Date()) else { return nil }
        if let cached = try caches.load(for: settings),
           cached.isValid(for: account, now: Date(), family: settings.addressFamily, settings: settings),
           cached.createdAt >= saved.startedAt || settings.cacheNeverExpires && saved.userInitiated != true { return nil }
        return saved
    }

    private func apply(_ cache: NodeCache) {
        guard cache.kind == selected.kind, cache.addressFamily == addressFamily else { return }
        results = Dictionary(cache.results.map { ($0.endpoint.id, $0) }, uniquingKeysWith: { _, new in new })
        endpoints = cache.results.map(\.endpoint)
        measurements = NodeMeasurementStore().load(for: cache)
        let stored = UserDefaults.standard.string(forKey: choiceKey)
        automaticSelection = stored == nil || stored == "auto"
        if !active {
            if let stored, stored != "auto", let manual = endpoints.first(where: { $0.id == stored }) {
                automaticSelection = false; selected = manual
            } else {
                automaticSelection = true
                if let first = preferredNode(in: cache) { selected = first }
            }
        }
    }

    func enteredForeground() {
        endBackgroundExecution()
        if let manager, manager.connection.status != status { refreshStatus() }
        foreground = true
        reloadPersistedTraffic()
        reloadSplitRules()
        startNetworkPathMonitor()
        Task { _ = await refreshAllSplitRules(onlyDue: true) }
        if !initialized {
            Task { await prepare() }
            return
        }
        if offlineSettingsRoot == nil { networkAccessPrimer.start() }
        if pendingAutoConnect == generation { Task { await connectAfterOptimizationIfReady() } }
        else { startPreparation() }
        verifyRestoredTunnel()
        discardRetiredRoutingRules()
        updateWatchdog()
        updateTrafficPolling()
    }
    func enteredBackground() {
        foreground = false
        watchdog.stop()
        stopTrafficPolling()
        guard scanning || measuring || connectionTask != nil || switching, backgroundTask == .invalid else { return }
        backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "Continue node preparation") { [weak self] in
            Task { @MainActor in self?.backgroundTimeExpired() }
        }
        if backgroundTask == .invalid { backgroundTimeExpired() }
        else { Diagnostics.record("preparation continues in background; measurements checkpointed after each round", process: "app") }
        #if DEBUG
        // UI tests exercise the same expiry path without assuming an iOS-specific time budget.
        if let argument = ProcessInfo.processInfo.arguments.first(where: { $0.hasPrefix("--test-background-expiry=") }),
           let seconds = Int(argument.dropFirst("--test-background-expiry=".count)), (1...60).contains(seconds), backgroundTask != .invalid {
            testBackgroundDeadline = Task { [weak self] in
                do { try await Task.sleep(nanoseconds: UInt64(seconds) * 1_000_000_000) } catch { return }
                self?.backgroundTimeExpired()
            }
        }
        #endif
    }
    private func endBackgroundExecution() {
        #if DEBUG
        testBackgroundDeadline?.cancel(); testBackgroundDeadline = nil
        #endif
        if backgroundTask != .invalid { UIApplication.shared.endBackgroundTask(backgroundTask); backgroundTask = .invalid }
    }
    private func backgroundTimeExpired() {
        guard !foreground else { return }
        preparationTask?.cancel()
        measurementTask?.cancel()
        endBackgroundExecution()
        if scanning {
            message = "系统后台执行时间已用完，进度已保存；回来后继续优选"
            progress = progress.stopped(failed: false, detail: message)
            Diagnostics.record("background time expired; preparation paused with durable checkpoint", process: "app")
        }
    }
    func scan() {
        guard canOptimize else { return }
        autoProtocolAttempted.removeAll()
        errorMessage = nil
        // Run bypass optimization over the physical interface without disconnecting an active VPN.
        startPreparation(force: !resumablePreparation, allowOptimization: true, allowWhileConnected: connected)
    }
    func stopScan() { preparationTask?.cancel() }

    func pausePreparation() {
        guard scanning else { return }
        preparationTask?.cancel()
        scanning = false
        resumablePreparation = true
        message = "已暂停优选，点击继续可从当前进度恢复"
        progress = progress.stopped(failed: false, detail: message)
    }

    func resumePreparation() {
        guard !scanning else { return }
        startPreparation(force: !resumablePreparation)
    }

    func probeResult(for endpoint: WARPEndpoint) -> ProbeResult? {
        results[endpoint.id] ?? cache?.results.first(where: { $0.endpoint == endpoint })
    }

    static func formatTraffic(_ bytes: UInt64) -> String {
        if bytes == 0 { return "0 MB" }
        let value = Double(bytes)
        let kb = 1_024.0
        let mb = 1_048_576.0
        let gb = 1_073_741_824.0
        let tb = 1_099_511_627_776.0
        if value >= tb { return String(format: "%.2f TB", value / tb) }
        if value >= gb { return String(format: "%.2f GB", value / gb) }
        if value >= mb { return String(format: "%.1f MB", value / mb) }
        return String(format: "%.0f KB", max(1, value / kb))
    }

    static func formatCompactTraffic(_ bytes: UInt64) -> String {
        if bytes == 0 { return "0M" }
        let value = Double(bytes)
        let kb = 1_024.0
        let mb = 1_048_576.0
        let gb = 1_073_741_824.0
        let tb = 1_099_511_627_776.0
        if value >= tb { return String(format: "%.1fT", value / tb) }
        if value >= gb { return String(format: "%.1fG", value / gb) }
        if value >= mb { return String(format: "%.1fM", value / mb) }
        return String(format: "%.0fK", max(1, value / kb))
    }

    var cacheExpiryShortText: String {
        guard let cache else { return scanning ? "优选中…" : "待优选" }
        let policy = cacheValidationSettings
        if policy.cacheNeverExpires { return "永不过期" }
        let expiry = cache.expiry(settings: policy)
        if Date() >= expiry { return "已过期" }
        let comps = Calendar.current.dateComponents([.month, .day], from: expiry)
        return "有效至 \(comps.month ?? 0)月\(comps.day ?? 0)日"
    }

    func refreshFromHomeCard() {
        guard !scanning, !measuring, !switching else { return }
        if connected {
            testCachedNodes()
        } else {
            startPreparation(force: true)
        }
    }

    private func hasValidCache(for kind: WARPProtocol, family: IPAddressFamily, settings: UserSettings) -> Bool {
        let config = settings.forProtocol(kind).connectionSettings
        guard let account = try? accounts.load(kind),
              let saved = try? caches.load(for: config) else { return false }
        return saved.isValid(for: account, now: Date(), family: family, settings: config)
    }

    private func lowestLatency(for kind: WARPProtocol, family: IPAddressFamily) -> Int? {
        guard let cached = try? caches.load(kind, family: family),
              !cached.results.isEmpty else { return nil }
        let savedMeasurements = NodeMeasurementStore().load(for: cached)
        return cached.results.compactMap { result -> Int? in
            if let live = savedMeasurements[result.endpoint.id]?.latencyMS, live > 0 { return live }
            if let med = result.median, med > 0 { return Int(med) }
            return nil
        }.min()
    }

    /// Compares the lowest measured/probed latency across both AWG and WG caches and picks the faster protocol.
    func bestCachedProtocol(family: IPAddressFamily? = nil) -> WARPProtocol {
        let targetFamily = family ?? settings.addressFamily
        let awgLatency = lowestLatency(for: .awg, family: targetFamily)
        let wgLatency = lowestLatency(for: .wg, family: targetFamily)
        switch (awgLatency, wgLatency) {
        case let (a?, w?):
            return w < a ? .wg : .awg
        case (.some, nil):
            return .awg
        case (nil, .some):
            return .wg
        case (nil, nil):
            return .awg
        }
    }

    func refreshTrafficStats() {
        reloadPersistedTraffic()
    }

    func clearTodayTraffic() {
        let updated = TrafficStatsStore.shared.clearToday()
        trafficStats = updated
        todayTrafficBytes = updated.todayBytes
        totalTrafficBytes = updated.totalBytes
    }

    func clearCurrentMonthTraffic() {
        let updated = TrafficStatsStore.shared.clearCurrentMonth(billingDay: settings.trafficBillingDay)
        trafficStats = updated
        todayTrafficBytes = updated.todayBytes
        totalTrafficBytes = updated.totalBytes
    }

    func clearAllTraffic() {
        let updated = TrafficStatsStore.shared.clearAll()
        trafficStats = updated
        todayTrafficBytes = updated.todayBytes
        totalTrafficBytes = updated.totalBytes
    }

    private func reloadPersistedTraffic() {
        let stats = TrafficStatsStore.shared.load()
        trafficStats = stats
        todayTrafficBytes = stats.todayBytes
        totalTrafficBytes = stats.totalBytes
    }

    private func startNetworkPathMonitor() {
        guard pathMonitor == nil else { return }
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            let label: String
            if path.status != .satisfied {
                label = "无网络"
            } else if path.usesInterfaceType(.wifi) {
                label = "Wi-Fi"
            } else if path.usesInterfaceType(.cellular) {
                label = "蜂窝"
            } else if path.usesInterfaceType(.wiredEthernet) {
                label = "有线"
            } else {
                label = "在线"
            }
            let physIface = path.availableInterfaces.first(where: { $0.type == .wifi })?.name
                ?? path.availableInterfaces.first(where: { $0.type == .cellular })?.name
                ?? path.availableInterfaces.first(where: { $0.type == .wiredEthernet })?.name
            Task { @MainActor [weak self] in
                self?.networkTypeLabel = label
                if let physIface { self?.currentPhysicalInterface = physIface }
            }
        }
        monitor.start(queue: DispatchQueue(label: "com.DSVPN.ui.pathmonitor", qos: .utility))
        pathMonitor = monitor
    }

    private func updateTrafficPolling() {
        reloadPersistedTraffic()
        guard foreground, connected, let session = manager?.connection as? NETunnelProviderSession else {
            stopTrafficPolling()
            return
        }
        guard trafficPollTask == nil else { return }
        trafficPollTask = Task { [weak self] in
            defer { self?.trafficPollTask = nil }
            while !Task.isCancelled {
                guard let self, self.foreground, self.connected else { break }
                TrafficStatsStore.shared.touchViewerHeartbeat()
                self.reloadPersistedTraffic()
                if let data = try? await ProviderMessageClient.send(
                    Data("traffic".utf8),
                    timeout: 1.2,
                    using: { payload, reply in try session.sendProviderMessage(payload, responseHandler: reply) }
                ),
                   let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   let todayNum = obj["today"] as? NSNumber,
                   let totalNum = obj["total"] as? NSNumber {
                    self.todayTrafficBytes = todayNum.uint64Value
                    self.totalTrafficBytes = totalNum.uint64Value
                }
                do { try await Task.sleep(nanoseconds: 2_000_000_000) } catch { break }
            }
        }
    }

    private func stopTrafficPolling() {
        trafficPollTask?.cancel()
        trafficPollTask = nil
        reloadPersistedTraffic()
    }

    private func connectAfterOptimizationIfReady() async {
        guard foreground, pendingAutoConnect == generation, !Task.isCancelled else { return }
        pendingAutoConnect = nil
        await connect()
    }


    func connect() async {
        if scanning, cacheIsFresh {
            let task = preparationTask
            task?.cancel()
            await task?.value
        }
        guard !preparingApp, !authorizingVPN, connectionTask == nil, !measuring, !switching, !disconnectingForOptimization, !active else { return }
        guard cacheIsFresh, let cache else {
            startPreparation()
            pendingAutoConnect = generation
            return
        }
        // Ensure the fast-first in-memory cache is persisted before the PacketTunnel extension reads it.
        if (try? caches.load(for: effectiveSettings)) == nil {
            try? caches.save(cache)
        }
        let automatic = automaticSelection
        let candidates = automatic ? CachedNodeChoice.rankedEndpoints(in: cache, measurements: measurements) : [selected]
        guard let first = candidates.first else { return }
        selected = first
        hideOptimizationStatus = true
        completedOptimizationStage = nil
        connectionProgress = "正在连接"
        stoppingConnection = false
        authorizingVPN = true
        connectionTask = Task { [self] in
            defer {
                authorizingVPN = false; connectionTask = nil; connectionProgress = nil
                endBackgroundExecution()
                if !active && errorMessage == nil { startPreparation() }
            }
            do {
                try await startTunnel(to: first, automatic: automatic)
                authorizingVPN = false
                try await verifyCandidates(candidates, automatic: automatic, startingConnection: true)
                storeChoice(endpoint: selected, automatic: automatic)
            } catch {
                if active { stopUnverifiedConnection() }
                if !Task.isCancelled { fail(error) }
            }
        }
        await connectionTask?.value
    }

    private func waitForTunnel() async throws {
        try await VPNConnectionAwaiter.wait(status: { self.manager?.connection.status ?? .invalid }, refresh: { self.refreshStatus() })
    }

    private func startTunnel(to endpoint: WARPEndpoint, automatic: Bool) async throws {
        trace = ""
        let preferences = settings.connectionSettings
        guard endpoint.matches(preferences) else { throw WARPError.message("隧道设置与节点不匹配。") }
        let manager = self.manager ?? NETunnelProviderManager()
        let config = NETunnelProviderProtocol()
        config.providerBundleIdentifier = WARPConfiguration.providerID
        config.serverAddress = endpoint.transportEndpoint.address
        config.providerConfiguration = ["host": endpoint.host, "port": endpoint.port, "kind": endpoint.kind.rawValue,
            "family": preferences.addressFamily.rawValue, "settings": try JSONEncoder().encode(preferences), "endpoint": try JSONEncoder().encode(endpoint),
            "sessionID": UUID().uuidString, "automatic": automatic]
        config.disconnectOnSleep = false
        config.excludeLocalNetworks = preferences.doNotSetDNS || (!preferences.dnsLeakProtection && preferences.addressFamily == .ipv4)
        manager.protocolConfiguration = config
        manager.localizedDescription = AppIdentity.vpnDisplayDescription
        manager.isEnabled = true
        manager.isOnDemandEnabled = settings.autoFailover
        manager.onDemandRules = settings.autoFailover ? [NEOnDemandRuleConnect()] : nil
        try await VPNAuthorizationFlow.start(save: { try await manager.saveToPreferences() },
            reload: { try await manager.loadFromPreferences(); self.manager = manager },
            start: { try Task.checkCancellation(); try manager.connection.startVPNTunnel() })
        message = "正在建立 \(endpoint.kind.detail) 隧道"
        refreshStatus()
    }

    func disconnect() {
        pendingAutoConnect = nil; measurementTask?.cancel(); connectionTask?.cancel()
        invalidateVerification(); stopUnverifiedConnection()
        message = "正在断开隧道"
    }

    func verify() async {
        guard connected, !switching, !verifying else { return }
        let ticket = UUID(); verificationID = ticket
        verifying = true; trace = ""; defer { if verificationID == ticket { verifying = false } }
        do {
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = 15
            config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            let session = URLSession(configuration: config, delegate: effectiveSettings.doNotSetDNS ? NoRedirectDelegate() : nil, delegateQueue: nil)
            defer { session.invalidateAndCancel() }
            let target = effectiveSettings.doNotSetDNS
                ? (addressFamily == .ipv6 ? "https://[2606:4700:4700::1111]/cdn-cgi/trace" : "https://1.1.1.1/cdn-cgi/trace")
                : "https://www.cloudflare.com/cdn-cgi/trace"
            var request = URLRequest(url: URL(string: target + "?dsvpn=\(UUID().uuidString)")!)
            if effectiveSettings.doNotSetDNS { request.setValue("one.one.one.one", forHTTPHeaderField: "Host") }
            var (data, response) = try await session.data(for: request)
            if effectiveSettings.doNotSetDNS, (response as? HTTPURLResponse)?.statusCode != 200 {
                (data, response) = try await session.data(from: URL(string: "https://one.one.one.one/cdn-cgi/trace?dsvpn=\(UUID().uuidString)")!)
            }
            guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw WARPError.message("出口验证 HTTP 状态异常") }
            let text = String(decoding: data, as: UTF8.self)
            let fields = Dictionary(text.split(separator: "\n").compactMap { line -> (String, String)? in
                let parts = line.split(separator: "=", maxSplits: 1); return parts.count == 2 ? (String(parts[0]), String(parts[1])) : nil
            }, uniquingKeysWith: { _, new in new })
            guard fields["warp"] == "on" || fields["warp"] == "plus" else { throw WARPError.message("HTTPS 可达，但出口未确认 WARP。") }
            if addressFamily == .ipv6 {
                guard IPAddressFamily.ipv6.contains(fields["ip"] ?? "") else {
                    throw WARPError.message("WARP 已连通，但尚未验证到 IPv6 出口。请重试验证或切换节点。")
                }
                // IP literals exercise both packet families without DNS or redirects.
                let literalSession = URLSession(configuration: config, delegate: NoRedirectDelegate(), delegateQueue: nil)
                defer { literalSession.invalidateAndCancel() }
                for (label, url) in [("IPv4", "https://1.1.1.1/cdn-cgi/trace"),
                                     ("IPv6", "https://[2606:4700:4700::1111]/cdn-cgi/trace")] {
                    let (_, response) = try await literalSession.data(from: URL(string: url)!)
                    guard let code = (response as? HTTPURLResponse)?.statusCode, (200..<400).contains(code) else {
                        throw WARPError.message("IPv6 出口正常，但 \(label) HTTPS 验证失败。")
                    }
                }
            }
            guard verificationID == ticket else { return }
            trace = "WARP 已验证 · \(fields["loc"] ?? "")\n\(addressFamily == .ipv6 ? "IPv6 出口" : "出口 IP")：\(fields["ip"] ?? "")"
                + (addressFamily == .ipv6 ? "\nIPv4 HTTPS 可达 · IPv6 HTTPS 可达" : "")
            message = "\(selected.kind.detail) 数据链路验证成功"
            Diagnostics.record("verification passed protocol=\(selected.kind.rawValue) family=\(addressFamily.rawValue) endpoint=\(selected.address) warp=\(fields["warp"] ?? "") exit=\(fields["ip"] ?? "")", process: "app")
        } catch { if verificationID == ticket { trace = "验证失败"; fail(error) } }
    }

    var diagnosticsOverview: String {
        var text = "MTU: \(effectiveSettings.effectiveMTU)\nDNS issued: \(!effectiveSettings.doNotSetDNS)\nDNS protection: \(effectiveSettings.dnsLeakProtection)\nStage: \(progress.stage.rawValue) \(progress.fraction)\nCore: BoringTun-L3 (Rust 0.6.0) · Probe: \(ClashVersion())\nVPN: \(statusLabel)\nProtocol: \(selected.kind.rawValue)\nFamily: \(addressFamily.rawValue)\n"
        if let connectionLocation { text += "Connection location: \(connectionLocation.country) \(connectionLocation.colo)\n" }
        return text
    }

    func diagnosticsReport() async -> String {
        if offlineSettingsRoot != nil { return diagnosticsOverview }
        if let diagnosticsReportTask { return await diagnosticsReportTask.value }
        let task = Task { await makeDiagnosticsReport() }
        diagnosticsReportTask = task
        let report = await task.value
        diagnosticsReportTask = nil
        return report
    }

    private func makeDiagnosticsReport() async -> String {
        let overview = diagnosticsOverview
        let effectiveSettings = effectiveSettings
        let cacheValidationSettings = cacheValidationSettings
        let (kind, family, cache, scanning) = (selected.kind, addressFamily, cache, scanning)
        let (accounts, caches, checkpoints) = (accounts, caches, checkpoints)
        #if DEBUG
        let settings = settings
        let measurements = measurements
        let measurementStatus = "Cached test: \(measuring ? "latency" : "none") nodes=\(testingNodeIDs.sorted().joined(separator: ","))\n"
        #endif
        let local = Task.detached(priority: .utility) {
            let cacheStatus: String
            if let cache, cache.kind == kind {
                if let account = try? accounts.load(kind),
                   cache.isValid(for: account, now: Date(), family: family, settings: cacheValidationSettings) {
                    if cacheValidationSettings.cacheNeverExpires {
                        cacheStatus = "节点缓存永不过期 · \(family.label)"
                    } else {
                        let expiry = cache.expiry(settings: cacheValidationSettings).formatted(date: .abbreviated, time: .shortened)
                        cacheStatus = "缓存有效至 \(expiry) · \(family.label)"
                    }
                } else {
                    cacheStatus = "节点缓存已过期"
                }
            } else {
                cacheStatus = scanning ? "正在准备节点" : "暂无有效节点缓存"
            }
            var text = overview + "Cache: \(cacheStatus)\n"
            #if DEBUG
            if let data = try? JSONEncoder().encode(measurements) {
                text += "Cached measurements: " + String(decoding: data, as: UTF8.self) + "\n"
            }
            text += measurementStatus
            if let encoded = try? JSONEncoder().encode(settings) {
                text += "Settings snapshot: " + String(decoding: encoded, as: UTF8.self) + "\n"
            }
            let counts = Dictionary(uniqueKeysWithValues: WARPProtocol.allCases.map { kind in
                (kind.rawValue, (try? CachedTunnelTarget.load(kind: kind, running: effectiveSettings, latest: settings, accounts: accounts, caches: caches))?.results.count ?? 0)
            })
            if let data = try? JSONSerialization.data(withJSONObject: counts, options: [.sortedKeys]) {
                text += "Local caches: " + String(decoding: data, as: UTF8.self) + "\n"
            }
            #endif
            if let cache {
                let quality: [String: Any] = ["schema": cache.schema, "nodes": cache.results.count,
                    "latencyRounds": cache.results.map { $0.samples.count }]
                if let data = try? JSONSerialization.data(withJSONObject: quality, options: [.sortedKeys]) {
                    text += "Quality cache: " + String(decoding: data, as: UTF8.self) + "\n"
                }
            }
            if let saved = try? Self.pendingCheckpoint(kind: kind, settings: effectiveSettings,
                                                        accounts: accounts, caches: caches, checkpoints: checkpoints) {
                let summary: [String: Any] = ["id": saved.id.uuidString, "screeningRounds": saved.cursor,
                    "completedNodes": saved.completed.count, "pendingNodes": saved.pending.count, "fraction": saved.progress.fraction,
                    "startedAt": saved.startedAt.timeIntervalSince1970]
                if let data = try? JSONSerialization.data(withJSONObject: summary, options: [.sortedKeys]) {
                    text += "Checkpoint: " + String(decoding: data, as: UTF8.self) + "\n"
                }
            }
            let logs = ["app", "probe", "tunnel"].map(Diagnostics.read).joined(separator: "\n")
            return (text, logs)
        }
        let provider = await providerDiagnostics()
        let (report, logs) = await local.value
        return report + provider + "\n" + logs
    }

    private func providerDiagnostics() async -> String {
        var text = ""
        if connected, let session = manager?.connection as? NETunnelProviderSession {
            let reply = try? await ProviderMessageClient.send(Data("status".utf8), timeout: 5) { try session.sendProviderMessage($0, responseHandler: $1) }
            if let reply, let object = try? JSONSerialization.jsonObject(with: reply) as? [String: Any] {
                text += "Provider MTU: \(object["mtu"] ?? "") · DNS issued: \(object["dnsIssued"] ?? "")\n端点：\(object["endpoint"] ?? "")\n上行包：\(object["packetsFromSystem"] ?? 0) · 下行包：\(object["packetsToSystem"] ?? 0)\n内存：\((object["memoryBytes"] as? Int64 ?? 0) / 1024 / 1024) MB\n"
                if let runtime = object["runtime"], let data = try? JSONSerialization.data(withJSONObject: runtime),
                   let state = try? JSONDecoder().decode(ActiveTunnelState.self, from: data) {
                    text += "Live tunnel: session=\(state.sessionID) revision=\(state.revision) tunOpens=\(state.tunOpenCount) endpoint=\(state.endpoint.id) started=\(state.startedAt.timeIntervalSince1970)\n"
                    text += "Live snapshot: " + String(decoding: data, as: UTF8.self) + "\n"
                }
            }
        }
        return text
    }
    private func nextAutoProtocol(after failed: WARPProtocol) -> WARPProtocol? {
        let order: [WARPProtocol] = [.awg, .wg]
        var tried = autoProtocolAttempted
        tried.insert(failed)
        return order.first { !tried.contains($0) }
    }

    private func updateWatchdog() {
        guard foreground, connected, settings.autoFailover, automaticSelection else {
            watchdog.stop()
            return
        }
        watchdog.start(
            probe: { [weak self] in
                guard let self, self.connected else { return true }
                let currentSettings = self.effectiveSettings
                return (try? await LiveNodeProbe.verify(settings: currentSettings, minimumTimeout: 10)) != nil
            },
            onFailoverNeeded: { [weak self] in
                await self?.performAutoFailover()
            }
        )
    }

    private func performAutoFailover() async {
        guard connected, settings.autoFailover, automaticSelection, !switching, !measuring, let cache else { return }
        let previous = runtimeState
        let alternatives = CachedNodeChoice.rankedEndpoints(in: cache, measurements: measurements)
            .filter { $0 != selected }
        guard !alternatives.isEmpty else { return }
        Diagnostics.record("watchdog initiating seamless failover from \(selected.id)", process: "app")
        switching = true
        invalidateVerification()
        defer { switching = false; refreshStatus(); updateWatchdog() }
        do {
            try await verifyCandidates(alternatives, automatic: true)
            storeChoice(endpoint: selected, automatic: true)
        } catch {
            Diagnostics.record("watchdog failover failed: \(error.localizedDescription)", process: "app")
            if let previous, systemConnected {
                do {
                    try await verifyCandidates([previous.endpoint], automatic: previous.automatic)
                } catch {
                    stopUnverifiedConnection()
                    fail(WARPError.message("当前线路已断开，请重新连接。"))
                }
            } else {
                stopUnverifiedConnection()
            }
        }
    }

    private func fail(_ error: Error) {
        errorMessage = error.localizedDescription; message = LocalizedText(error.localizedDescription)
        if scanning { progress = progress.stopped(failed: true, detail: message) }
        Diagnostics.record(error.localizedDescription, process: "app")
    }
}

extension VPNModel {
    static let routingRefreshInterval: TimeInterval = 6 * 60 * 60

    private var routingStore: RoutingRuleStore { RoutingRuleStore(home: offlineSettingsRoot) }
    private func loadRoutingDate() {
        routingLastUpdated = (try? routingStore.current(region: settings.routing.region))?.updatedAt
    }

    private var nextRoutingCheck: Date {
        UserDefaults.standard.object(forKey: routingCheckKey(settings.routing.region)) as? Date ?? .distantPast
    }

    private func routingCheckKey(_ region: RoutingRegion) -> String { "routing-next-check.\(region.rawValue)" }

    private func discardRetiredRoutingRules(downloadID: UUID? = nil) {
        guard hasLoadedVPNStatus, !switching,
              routingJob == nil || routingJob?.id == downloadID else { return }
        let connStatus = manager?.connection.status ?? .invalid
        guard connStatus != .connecting && connStatus != .reasserting && connStatus != .disconnecting && !authorizingVPN else { return }
        var protected = Set([settings.routing.region])
        if connStatus == .connected {
            guard let state = runtimeState else { return }
            if state.routingRevision != nil { protected.insert(state.settings.routing.region) }
        } else if offlineSettingsRoot == nil, manager == nil, let state = try? ActiveTunnelStore().load(), state.routingRevision != nil {
            protected.insert(state.settings.routing.region)
        }
        do { try routingStore.discardRetired(keeping: protected) }
        catch { Diagnostics.record("old routing rule cleanup failed: \(error.localizedDescription)", process: "app") }
    }

    /// Legacy `.mrs` rule updater has been retired in favor of `SplitRuleStore` + `SplitRuleFetcher`.
    func downloadRoutingRules() {}

    func refreshRoutingIfNeeded() {}

    private func scheduleRoutingSync() {
        routingSyncPending = true
        resumeRoutingSync()
    }

    private func resumeRoutingSync() {
        guard routingSyncPending, routingSyncTask == nil, connected, !switching, !measuring else { return }
        routingSyncPending = false
        routingSyncTask = Task { [self] in
            defer { routingSyncTask = nil; resumeRoutingSync() }
            do { try await applyRouting() }
            catch {
                Diagnostics.record("route reload failed: \(error.localizedDescription)", process: "app")
            }
        }
    }

    private func applyRouting(snapshot: RoutingSnapshot? = nil) async throws {
        guard connected, !switching, !measuring, let current = runtimeState else { return }
        let desired = settings.routing
        let desiredRevision: String?
        if desired.mode == .split {
            guard let revision = try? SplitRuleStore.shared.currentRevision() else {
                throw WARPError.message("分流索引尚未发布或损坏，拒绝切换路由。")
            }
            desiredRevision = revision
        } else { desiredRevision = nil }
        guard desired != current.settings.routing || desiredRevision != current.routingRevision else { return }
        switching = true
        defer { switching = false; refreshStatus() }
        let state = try await hotSwitch(to: current.endpoint, automatic: current.automatic,
            routing: .init(preferences: desired, revision: desiredRevision))
        acceptRuntime(state, preservingVerification: true)
    }

    // MARK: - Split Rule Subscriptions & FINAL Policy

    func fetchSplitRuleLogs() async -> SplitRuleLogSnapshot? {
        SplitRuleLogStore.shared.touchViewerHeartbeat()
        if let session = manager?.connection as? NETunnelProviderSession, session.status == .connected,
           let data = try? await ProviderMessageClient.send(Data("split_logs".utf8), timeout: 1.5, using: {
               try session.sendProviderMessage($0, responseHandler: $1)
           }),
           let decoded = try? JSONDecoder().decode(SplitRuleLogSnapshot.self, from: data) {
            return decoded
        }
        return SplitRuleLogStore.shared.loadSnapshot()
    }

    func clearSplitRuleLogs() async {
        SplitRuleLogStore.shared.markCleared()
        guard let session = manager?.connection as? NETunnelProviderSession, session.status == .connected else { return }
        _ = try? await ProviderMessageClient.send(Data("split_logs_clear".utf8), timeout: 1.5) {
            try session.sendProviderMessage($0, responseHandler: $1)
        }
    }

    func reloadSplitRules() {
        guard splitPublishTask == nil else { return }
        splitRuleConfig = SplitRuleStore.shared.loadConfig()
        publishedSplitRevision = try? SplitRuleStore.shared.currentRevision()
        if publishedSplitRevision == nil || UserDefaults.standard.bool(forKey: Self.pendingSplitKey) {
            _ = persistAndApplySplitRules()
        }
    }

    func setFinalSplitAction(_ action: RuleAction) {
        guard splitRuleConfig.finalAction != action else { return }
        splitRuleConfig.finalAction = action
        persistAndApplySplitRules()
    }

    func toggleSplitRule(id: UUID, enabled: Bool) {
        guard let idx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == id }) else { return }
        splitRuleConfig.subscriptions[idx].enabled = enabled
        persistAndApplySplitRules()
    }

    func moveSplitRule(id: UUID, offset: Int) {
        guard let idx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == id }) else { return }
        let target = idx + offset
        guard splitRuleConfig.subscriptions.indices.contains(target) else { return }
        let item = splitRuleConfig.subscriptions.remove(at: idx)
        splitRuleConfig.subscriptions.insert(item, at: target)
        persistAndApplySplitRules()
    }

    func deleteSplitRule(id: UUID) {
        guard let idx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == id }),
              !splitRuleConfig.subscriptions[idx].isBuiltIn else { return }
        splitRuleConfig.subscriptions.remove(at: idx)
        SplitRuleStore.shared.removeParsed(id: id)
        persistAndApplySplitRules()
    }

    @discardableResult
    func saveSplitRule(_ subscription: RuleSubscription, fetchNow: Bool) async -> String? {
        var sub = subscription
        if fetchNow {
            do {
                let parsed = try await SplitRuleFetcher.fetchAndParse(urlString: sub.url)
                try SplitRuleStore.shared.saveParsedChecked(parsed, id: sub.id)
                sub.ipCount = parsed.ipv4CIDRs.count
                sub.domainCount = parsed.domainCount
                sub.lastUpdatedAt = Date()
                sub.lastError = nil
            } catch {
                return error.localizedDescription
            }
        }
        upsertSplitSubscription(sub)
        return await persistAndApplySplitRules().value
    }

    func refreshAllSplitRules(onlyDue: Bool) async -> String {
        guard !updatingSplitRules else { return "规则正在更新中" }
        let targets = splitRuleConfig.subscriptions.filter { sub in
            onlyDue ? sub.isDueForUpdate : sub.enabled
        }
        guard !targets.isEmpty else { return "所有规则均在有效期内" }
        updatingSplitRules = true
        defer { updatingSplitRules = false }
        var succeeded = 0
        var failed = 0
        for sub in targets {
            var updated = sub
            do {
                let parsed = try await SplitRuleFetcher.fetchAndParse(urlString: sub.url)
                try SplitRuleStore.shared.saveParsedChecked(parsed, id: sub.id)
                updated.ipCount = parsed.ipv4CIDRs.count
                updated.domainCount = parsed.domainCount
                updated.lastUpdatedAt = Date()
                updated.lastError = nil
                succeeded += 1
            } catch {
                updated.lastError = error.localizedDescription
                failed += 1
            }
            upsertSplitSubscription(updated)
        }
        if let issue = await persistAndApplySplitRules().value { return issue }
        if failed == 0 {
            return "已更新 \(succeeded) 组规则"
        }
        return "已更新 \(succeeded) 组，\(failed) 组失败"
    }

    private func upsertSplitSubscription(_ sub: RuleSubscription) {
        if let idx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == sub.id }) {
            splitRuleConfig.subscriptions[idx] = sub
        } else {
            splitRuleConfig.subscriptions.append(sub)
        }
    }

    @discardableResult
    private func persistAndApplySplitRules() -> Task<String?, Never> {
        let snapshot = splitRuleConfig
        splitPublishTask?.cancel()
        let previous = splitPublishTask
        let id = UUID()
        splitPublishID = id
        compilingSplitRules = true
        splitRuleIssue = nil
        UserDefaults.standard.set(true, forKey: Self.pendingSplitKey)
        let task = Task<String?, Never> { [self] in
            _ = await previous?.value
            guard id == splitPublishID else { return "已由较新的规则更新替代" }
            guard !Task.isCancelled else { return "规则发布已取消" }
            defer { if id == splitPublishID { compilingSplitRules = false; splitPublishTask = nil } }
            do {
                let revision = try await Task.detached(priority: .utility) {
                    let store = SplitRuleStore.shared
                    try store.saveConfigChecked(snapshot)
                    return try store.compileAndPublish(config: snapshot).revision
                }.value
                if id == splitPublishID {
                    publishedSplitRevision = revision
                    UserDefaults.standard.removeObject(forKey: Self.pendingSplitKey)
                    if connected && settings.routing.mode == .split { scheduleRoutingSync() }
                }
                return nil
            } catch {
                let reason = "规则未发布：\(error.localizedDescription)"
                if id == splitPublishID { splitRuleIssue = reason }
                Diagnostics.record(reason, process: "app")
                return reason
            }
        }
        splitPublishTask = task
        return task
    }
}

private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
}

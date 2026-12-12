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
    var selected = WARPEndpoint.placeholder(for: UserSettings())
    var settings = UserSettings()
    var routingLastUpdated: Date?
    var splitRuleConfig: SplitRuleConfig = SplitRuleStore.shared.loadConfig()
    var updatingSplitRules = false
    var compilingSplitRules = false
    var splitRuleIssue: String?
    var publishedSplitRevision: String?
    @ObservationIgnored var splitPublishTask: Task<String?, Never>?
    @ObservationIgnored var splitRefreshTask: Task<String, Never>?
    @ObservationIgnored var splitPublishID = UUID()
    static let pendingSplitKey = "split-index-needs-publication-v1"
    var needsInitialSplitRuleSync: Bool {
        settings.routing.mode == .split && splitRuleConfig.finalAction == .direct && splitRuleConfig.enabledRuleCount == 0
    }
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
    @ObservationIgnored var routingSyncPending = false
    @ObservationIgnored var routingSyncTask: Task<Void, Never>?
    var progress = PreparationProgress.initial
    var optimizationCompletedAt: Date?
    var completedOptimizationStage: PreparationProgress?
    var hideOptimizationStatus = false
    var connectionProgress: LocalizedText?
    var automaticSelection = true
    var switching = false
    var disconnectingForOptimization = false
    var measuring = false
    var testingNodeIDs = Set<String>()
    var verifiedRuntime: ActiveTunnelState?
    @ObservationIgnored var connectionTask: Task<Void, Never>?
    @ObservationIgnored var stopTask: Task<Void, Never>?
    @ObservationIgnored var stoppingConnection = false
    var measurements: [String: NodeMeasurement] = [:]
    var connectionLocation: ConnectionLocation?
    var connectionLatency: Int?
    var connectedAt: Date?
    var trafficStats: TrafficStats = TrafficStatsStore.shared.load()
    var todayTrafficBytes: UInt64 = 0
    var totalTrafficBytes: UInt64 = 0

    var todayRxBytes: UInt64 { trafficStats.todayRxBytes }
    var todayTxBytes: UInt64 { trafficStats.todayTxBytes }

    var configuredTrafficSummary: TrafficSummary {
        trafficStats.summary(for: settings.trafficDisplayPeriod, billingDay: settings.trafficBillingDay)
    }
    var networkTypeLabel: String = "Wi-Fi"
    var nodeLocations: [String: ConnectionLocation] = [:]
    var switchingTargetID: String?
    var nodeSwitchError: String?
    var nodeRefreshNotice: String?
    struct GLaDOSGroupSection: Identifiable, Equatable {
        let group: AnyTLSNodeGroup
        let nodes: [AnyTLSNode]
        var id: String { group.id }
    }

    struct GLaDOSSubscriptionGroupSection: Identifiable, Equatable {
        let scopeID: String
        let title: String
        let isManual: Bool
        let groups: [GLaDOSGroupSection]
        var id: String { scopeID }
        var totalNodeCount: Int { groups.reduce(0) { $0 + $1.nodes.count } }
    }

    var gladosSubscriptions: [GLaDOSSubscriptionBundle] = []
    var gladosActiveSubscriptionID: String?
    var gladosManualNodes: [AnyTLSNode] = []
    var gladosSlotAssignments: [UInt8: String] = [:]
    var gladosGroups: [GLaDOSGroupSection] = []
    var gladosSubscriptionSections: [GLaDOSSubscriptionGroupSection] = []
    var gladosSelectionMode: AnyTLSSelectionMode?
    var gladosRuleBindings: [String: AnyTLSRuleTarget] = [:]
    var gladosLatenciesMs: [String: Int] = [:]
    var gladosMeasuring = false
    var gladosImporting = false
    var gladosError: String?
    @ObservationIgnored lazy var gladosStore: GLaDOSSubscriptionStore = GLaDOSSubscriptionStore()
    @ObservationIgnored let notificationService = NotificationCenterService()
    @ObservationIgnored var lastTrafficMilestoneBytes: UInt64 = 0
    @ObservationIgnored var lastPeriodicReportAt: Date?
    struct RefreshBenchmark {
        let endpoint: WARPEndpoint
        let latencyMS: Int
        let probeResult: ProbeResult?
        let measurement: NodeMeasurement?
    }
    @ObservationIgnored var pendingRefreshBenchmark: RefreshBenchmark?
    @ObservationIgnored private var trafficPollTask: Task<Void, Never>?
    @ObservationIgnored private var pathMonitor: NWPathMonitor?
    @ObservationIgnored var currentPhysicalInterface: String?
    @ObservationIgnored var isPhysicalNetworkSatisfied = true
    @ObservationIgnored var lastRestoredVerifyFailureUptime: TimeInterval = 0
    @ObservationIgnored var restoredVerifyFailCount = 0
    var preparingApp = false
    var hasLoadedVPNStatus = false
    var authorizingVPN = false
    var connectSuccessFeedbackCount = 0
    @ObservationIgnored var userInitiatedConnectPending = false
    @ObservationIgnored private let networkAccessPrimer = NetworkAccessPrimer()
    @ObservationIgnored let watchdog = TunnelWatchdog()
    @ObservationIgnored var autoProtocolAttempted: Set<WARPProtocol> = []
    @ObservationIgnored var measurementTask: Task<Void, Never>?
    @ObservationIgnored var measurementOrigin: CachedNodeChoice?
    var displaySelected: WARPEndpoint { measurementOrigin?.endpoint ?? selected }
    var displayAutomatic: Bool { measurementOrigin?.automatic ?? automaticSelection }
    var selectionUnavailable: Bool { switching || scanning || measuring || disconnectingForOptimization || active && !connected }
    var nodeSwitchingUnavailable: Bool { switching || measuring || disconnectingForOptimization || (active && !connected && !restoredVerificationDegraded) }
    var canChangeProtocol: Bool { !switching && !measuring && !disconnectingForOptimization && (!active || connected) }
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
    @ObservationIgnored var runningSettings: UserSettings?
    @ObservationIgnored var runtimeState: ActiveTunnelState?
    @ObservationIgnored var switchingTask: Task<Void, Never>?
    @ObservationIgnored var verificationID = UUID()
    var effectiveSettings: UserSettings { (active ? runningSettings ?? settings : settings).connectionSettings }
    var cacheValidationSettings: UserSettings { effectiveSettings.withCachePolicy(from: settings) }
    var addressFamily: IPAddressFamily { effectiveSettings.addressFamily }
    var selectionKey: String { "\(effectiveSettings.protocolKey):\(addressFamily.rawValue)" }
    var choiceKey: String { "node-choice.\(selectionKey)" }
    var results: [String: ProbeResult] = [:]
    var endpoints: [WARPEndpoint] = []
    var scanning = false
    var resumablePreparation = false
    var verifying = false
    var message: LocalizedText = "正在检查注册与节点缓存"
    var trace = ""
    var errorMessage: String?
    var cache: NodeCache?
    @ObservationIgnored var manager: NETunnelProviderManager?
    var personalAccount: WARPAccount? = KeychainAccountStore(slot: .personal).loadSafe(.awg)
    var savedPersonalAccounts: [WARPAccount] = PersonalAccountLibraryStore().loadAllSafe()
    var accounts: KeychainAccountStore { KeychainAccountStore.forSettings(effectiveSettings) }
    @ObservationIgnored let personalAccounts = KeychainAccountStore(slot: .personal)
    @ObservationIgnored let personalAccountLibrary = PersonalAccountLibraryStore()
    @ObservationIgnored let caches = NodeCacheStore()
    @ObservationIgnored let checkpoints = OptimizationCheckpointStore()
    @ObservationIgnored var preparationTask: Task<Void, Never>?
    @ObservationIgnored var secondaryProtocolTask: Task<Void, Never>?
    @ObservationIgnored var restartOptimizationAfterDisconnect = false
    @ObservationIgnored var generation = UUID()
    @ObservationIgnored var pendingAutoConnect: UUID?
    @ObservationIgnored var taskKind: WARPProtocol?
    @ObservationIgnored var taskFamily: IPAddressFamily?
    @ObservationIgnored var taskPreference: UserSettings.ProtocolPreference?
    @ObservationIgnored var syncingPersonalAccount = false
    @ObservationIgnored private var observer: NSObjectProtocol?
    @ObservationIgnored var diagnosticsReportTask: Task<String, Never>?
    @ObservationIgnored var settingsDebounceTask: Task<Void, Never>?
    @ObservationIgnored var routingSyncDebounceTask: Task<Void, Never>?
    @ObservationIgnored var splitLogsIPCUnavailable = false
    @ObservationIgnored var userInitiatedDisconnect = false
    @ObservationIgnored var hotSwitchInFlight = false
    @ObservationIgnored var hotSwitchWaiters: [(id: UUID, continuation: CheckedContinuation<Void, Never>)] = []
    @ObservationIgnored var appFailedEndpoints: [String: TimeInterval] = [:]
    @ObservationIgnored var managersLoadTimedOut = false
    @ObservationIgnored var runningIncludeAllNetworks = false
    var isIncludeAllNetworksActive: Bool {
        effectiveSettings.privacyMode == .strict
            && (effectiveSettings.routing.mode == .global || splitRuleConfig.finalAction != .direct)
    }
    @ObservationIgnored let offlineSettingsRoot: URL? = {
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
    @ObservationIgnored var initialized = false

    deinit {
        if let observer { NotificationCenter.default.removeObserver(observer) }
        pathMonitor?.cancel()
        trafficPollTask?.cancel()
        preparationTask?.cancel()
        secondaryProtocolTask?.cancel()
        settingsDebounceTask?.cancel()
        measurementTask?.cancel()
        switchingTask?.cancel()
        connectionTask?.cancel()
        stopTask?.cancel()
        diagnosticsReportTask?.cancel()
        routingSyncTask?.cancel()
        splitPublishTask?.cancel()
        splitRefreshTask?.cancel()
        routingJob?.task.cancel()
        #if DEBUG
        testBackgroundDeadline?.cancel()
        #endif
    }
    @ObservationIgnored var foreground = true
    @ObservationIgnored var taskFingerprint: String?
    @ObservationIgnored var taskCacheLifetime: TimeInterval?

    var active: Bool { [.connected, .connecting, .reasserting, .disconnecting].contains(status) }
    var busy: Bool { active || switching || measuring || authorizingVPN || stoppingConnection }
    var systemConnected: Bool { status == .connected }
    var connected: Bool { systemConnected && verifiedRuntime != nil && verifiedRuntime == runtimeState }
    var restoredVerificationDegraded: Bool {
        systemConnected && !connected && restoredVerifyFailCount > 0 && connectionTask == nil && !switching && !authorizingVPN
    }
    var displayedVPNStatus: NEVPNStatus {
        if authorizingVPN && !active { return .connecting }
        if systemConnected && !connected {
            return restoredVerificationDegraded ? .connected : .connecting
        }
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
        if systemConnected && !connected && !authorizingVPN { return "正在验证" }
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
            if foreground {
                verifyRestoredTunnel()
            }
        }
        if let offlineSettingsRoot {
            try? FileManager.default.createDirectory(at: offlineSettingsRoot, withIntermediateDirectories: true)
        }
        initialized = true
        if offlineSettingsRoot == nil {
            Diagnostics.rotatePreservingTail("app", maxLines: 200)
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
        if offlineSettingsRoot != nil { initialized = false; return }
        do {
            let managers = try await Self.loadManagersWithTimeout(seconds: 3.0)
            managersLoadTimedOut = false
            manager = managers.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == WARPConfiguration.providerID }
            refreshStatus()
        } catch {
            managersLoadTimedOut = true
            // Discovering a saved VPN is optional before the user's first connection. System
            // preference authorization or neagent stall errors must not block UI startup.
            Diagnostics.record("VPN preferences not yet available: \(error.localizedDescription)", process: "app")
        }
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] notification in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let conn = notification.object as? NEVPNConnection,
                   let current = self.manager?.connection,
                   conn !== current {
                    return
                }
                self.refreshStatus()
            }
        }
        if foreground, active, selected.kind != settings.tunnelProtocol {
            beginProtocolSwitch(to: settings.tunnelProtocol, previousSettings: settings.forProtocol(selected.kind))
        } else { startPreparation(allowOptimization: foreground && settings.autoConnectAfterOptimization) }
        if foreground && settings.accountMode == .personal {
            Task { [weak self] in await self?.syncPersonalAccountStatusIfNeeded(force: false) }
        }
    }

    static func loadManagersWithTimeout(seconds: Double) async throws -> [NETunnelProviderManager] {
        try await withCheckedThrowingContinuation { continuation in
            let lock = NSLock()
            var finished = false
            let finish: (Result<[NETunnelProviderManager], Error>) -> Void = { result in
                lock.lock()
                if finished {
                    lock.unlock()
                    return
                }
                finished = true
                lock.unlock()
                continuation.resume(with: result)
            }
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + seconds) {
                finish(.failure(WARPError.message("读取系统 VPN 配置超时，已跳过等待。")))
            }
            NETunnelProviderManager.loadAllFromPreferences { managers, error in
                if let error {
                    finish(.failure(error))
                } else {
                    finish(.success(managers ?? []))
                }
            }
        }
    }

    func selectProtocolPreference(_ preference: UserSettings.ProtocolPreference) {
        guard canChangeProtocol, preference != settings.protocolPreference else { return }
        var value = settings
        value.protocolPreference = preference
        if preference == .glados {
            if value.selectedGLaDOSNodeID == nil {
                value.selectedGLaDOSNodeID = activeGLaDOSNode?.id
            }
        } else if let concrete = preference.concreteProtocol {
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


    func applySettings(_ value: UserSettings) throws {
        let value = try value.validated()
        guard !switching, !measuring, !disconnectingForOptimization else { throw WARPError.message("正在切换或测试，请稍候。") }
        let old = settings
        let protocolChanged = old.protocolKey != value.protocolKey
        let preferenceChanged = old.protocolPreference != value.protocolPreference
        let regionChanged = old.routing.region != value.routing.region
        let accountModeChanged = old.accountMode != value.accountMode
        guard !active || !accountModeChanged else { throw WARPError.message("请先断开 VPN 连接后再切换节点账号。") }
        guard !active || connected || !protocolChanged else { throw WARPError.message("连接状态正在变化，请稍后切换协议。") }
        try value.save(root: offlineSettingsRoot)
        settings = value
        if old.routing != value.routing {
            if regionChanged {
                routingJob?.task.cancel()
            }
            scheduleRoutingSync()
        }
        if !value.autoConnectAfterOptimization { pendingAutoConnect = nil }
        if old.autoFailover != value.autoFailover { updateWatchdog() }
        if old.onDemandEnabled != value.onDemandEnabled, active, let manager {
            manager.isOnDemandEnabled = value.onDemandEnabled
            manager.onDemandRules = value.onDemandEnabled ? [NEOnDemandRuleConnect()] : nil
            Task { @MainActor [weak self] in
                do {
                    try await manager.saveToPreferences()
                } catch {
                    guard let self else { return }
                    manager.isOnDemandEnabled = old.onDemandEnabled
                    manager.onDemandRules = old.onDemandEnabled ? [NEOnDemandRuleConnect()] : nil
                    var reverted = self.settings
                    reverted.onDemandEnabled = old.onDemandEnabled
                    self.settings = reverted
                    try? reverted.save(root: self.offlineSettingsRoot)
                    self.errorMessage = "断网自动重连同步失败：\(error.localizedDescription)"
                }
            }
        }
        if connected, protocolChanged {
            beginProtocolSwitch(to: value.tunnelProtocol, previousSettings: old)
            return
        }
        if active {
            if preferenceChanged && value.protocolPreference == .glados {
                if let gladosNode = activeGLaDOSNode {
                    beginGLaDOSSwitch(to: gladosNode, previousSettings: old)
                } else {
                    try? old.save(root: offlineSettingsRoot)
                    settings = old
                    errorMessage = "请先在「设置 -> 高级选项 -> AnyTLS 节点」导入订阅或添加节点。"
                }
                return
            } else if preferenceChanged && old.protocolPreference == .glados && value.protocolPreference != .glados {
                beginWARPSwitchFromGLaDOS(previousSettings: old)
                return
            } else if preferenceChanged && value.protocolPreference == .auto {
                let sibling: WARPProtocol = (value.tunnelProtocol == .awg) ? .wg : .awg
                if !hasValidCache(for: sibling, family: addressFamily, settings: effectiveSettings) {
                    message = "另一协议暂无缓存，断开后将自动补测并择优"
                }
            } else if old.privacyMode != value.privacyMode {
                message = value.privacyMode == .strict ? "已开启强力隐私保护，断线锁网将在重新连接后完全生效" : "隐私保护设置已保存并将在隧道内自动同步"
            } else if old.customDNS != value.customDNS {
                message = "解析服务器已保存并将在隧道内自动同步"
            } else if old.measurementFingerprint != value.measurementFingerprint || old.cacheLifetime != value.cacheLifetime {
                message = "设置已保存，网络与优选设置将在断开后应用"
            }
            return
        }
        let changed = protocolChanged || accountModeChanged || old.measurementFingerprint != value.measurementFingerprint
        if changed {
            completedOptimizationStage = nil
            selected = WARPEndpoint.placeholder(for: value)
            cache = nil; endpoints = []; results = [:]; trace = ""; errorMessage = nil
        }
        if value.protocolPreference != .glados,
           (changed || old.cacheLifetime != value.cacheLifetime || (preferenceChanged && value.protocolPreference == .auto)) {
            settingsDebounceTask?.cancel()
            let allowOpt = foreground && settings.autoConnectAfterOptimization
            settingsDebounceTask = Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 350_000_000)
                guard let self, !Task.isCancelled, !self.active else { return }
                self.startPreparation(allowOptimization: allowOpt)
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
        else { startPreparation(allowOptimization: foreground && settings.autoConnectAfterOptimization) }
        verifyRestoredTunnel()
        updateWatchdog()
        updateTrafficPolling()
    }
    func enteredBackground() {
        foreground = false
        watchdog.stop()
        stopTrafficPolling()
        stopNetworkPathMonitor()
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
    func endBackgroundExecution() {
        #if DEBUG
        testBackgroundDeadline?.cancel(); testBackgroundDeadline = nil
        #endif
        if backgroundTask != .invalid { UIApplication.shared.endBackgroundTask(backgroundTask); backgroundTask = .invalid }
    }
    func backgroundTimeExpired() {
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

    func reloadPersistedTraffic() {
        let stats = TrafficStatsStore.shared.load()
        trafficStats = stats
        todayTrafficBytes = stats.todayBytes
        totalTrafficBytes = stats.totalBytes
    }

    func startNetworkPathMonitor() {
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
            let interfaceKey: String = path.status == .satisfied
                ? Set(path.availableInterfaces
                    .filter { $0.type == .wifi || $0.type == .cellular || $0.type == .wiredEthernet }
                    .map(\.name))
                    .sorted()
                    .joined(separator: ",")
                : ""
            let satisfied = path.status == .satisfied
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.isPhysicalNetworkSatisfied = satisfied
                self.networkTypeLabel = label
                if let physIface { self.currentPhysicalInterface = physIface }
                if !interfaceKey.isEmpty { self.watchdog.handlePathUpdate(interfaceKey: interfaceKey) }
            }
        }
        monitor.start(queue: DispatchQueue(label: AppIdentity.effectiveBundleID + ".ui.pathmonitor", qos: .utility))
        pathMonitor = monitor
    }

    func stopNetworkPathMonitor() {
        pathMonitor?.cancel()
        pathMonitor = nil
    }

    func updateTrafficPolling() {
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
                    await self.evaluateNotificationTriggersIfNeeded()
                }
                do { try await Task.sleep(nanoseconds: 2_000_000_000) } catch { break }
            }
        }
    }

    func stopTrafficPolling() {
        trafficPollTask?.cancel()
        trafficPollTask = nil
        reloadPersistedTraffic()
    }

}

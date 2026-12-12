import Darwin
import Foundation
import NetworkExtension

/// Pure Native L3 PacketTunnelProvider powered by Rust BoringTun + Apple NWUDPSession.
/// Zero Go runtime, zero Mihomo, zero gVisor: ~3-9 MiB RSS at full line rate.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let queue = DispatchQueue(label: AppIdentity.tunnelQueueLabel)
    private var nativeL3: RustV4Tunnel?
    private var selected: WARPEndpoint?
    private var started: Date?
    private var preferences = UserSettings()
    private var appliedMTU: Int?
    private var tunOpenCount = 0
    private var runtimeState: ActiveTunnelState?
    private var runningCache: NodeCache?
    private let runtimeStore = ActiveTunnelStore()
    private var lastFlushedSessionRx: UInt64 = 0
    private var lastFlushedSessionTx: UInt64 = 0
    private var cachedTrafficStats = TrafficStats.empty()
    private var hasUnpersistedTrafficBytes = false
    private var lastTrafficResetToken: String?
    private var lastTrafficFlushUptime: TimeInterval = 0
    private var defaultPathObs: NSKeyValueObservation?
    private var pathDebounceItem: DispatchWorkItem?
    private var lastPathStatus: NWPathStatus = .invalid
    private var lastPathExpensive: Bool?
    private var lastObservedPath: NWPath?
    private var lastSameTypePathReconnectUptime: TimeInterval = 0
    private var trafficFlushTimer: DispatchSourceTimer?
    private var maintenanceTimer: DispatchSourceTimer?
    private var maintenanceIntervalMs: Int = 2_000
    private var maintenanceTickCount: UInt64 = 0
    private var switchDirWatcher: DispatchSourceFileSystemObject?
    private var watchdogLastTxPackets: UInt64 = 0
    private var watchdogLastRxPackets: UInt64 = 0
    private var watchdogTxAtStallStart: UInt64 = 0
    private var watchdogStallSinceUptime: TimeInterval?
    private var watchdogLastFailoverUptime: TimeInterval = 0
    private var watchdogFailedEndpoints = WatchdogFailedEndpointTable(ttl: PacketTunnelProvider.watchdogFailedTTL)
    private var lastReportedErrorStats = RustV4Tunnel.EngineErrorStats.zero
    private var lastHealthAnomalyLogUptime: TimeInterval = 0
    private var lastHealthSnapshotSaveUptime: TimeInterval = 0
    private var lastRSSAlertUptime: TimeInterval = 0
    private static let watchdogFailedTTL: TimeInterval = 600
    private var lastFlushedLogVersion: UInt64 = 0
    private var lastLogFlushUptime: TimeInterval = 0
    private var lastClearToken: String?
    private var lastClearTokenModDate: Date?
    private var lastTrafficResetTokenModDate: Date?
    private var lastCompiledModDate: Date?
    private var lastSettingsModDate: Date?
    private var lastDirectRouteVersion: UInt64 = 0
    private var lastDirectRouteRefreshUptime: TimeInterval = 0
    private var isSleeping = false
    private var activeAccount: WARPAccount?
    private var activeGLaDOSNode: AnyTLSNode?
    private var activePolicy: ProviderRoutingPolicy = .global
    private var installedSettings: NEPacketTunnelNetworkSettings?
    private var activeRouteMode: RouteCaptureMode = .global
    private var activeIncludedRoutes: Int = 1
    private var activeExcludedRoutes: Int = 0
    private var settingsOutcomeUnknown = false
    private var settingsGeneration: UInt64 = 0
    private var isApplyingSettingsOrSwitching = false
    private var hasCancelledTunnel = false

    private func cancelTunnelOnce(_ error: Error) {
        guard !hasCancelledTunnel else { return }
        hasCancelledTunnel = true
        cancelTunnelWithError(error)
    }

    private static func processMemoryFootprint() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size) / 4
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? info.phys_footprint : 0
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        queue.async { [self] in
            do {
                signal(SIGPIPE, SIG_IGN)
                if let earlyConfig = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration {
                    AppIdentity.adoptProviderAppGroup(earlyConfig["appGroup"] as? String)
                }
                hasCancelledTunnel = false
                Diagnostics.rotatePreservingTail("tunnel", maxLines: 200)
                guard let config = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration else {
                    throw WARPError.message("缺少节点配置。")
                }
                if (config["primaryKind"] as? String) == "glados" {
                    try startGLaDOSTunnelLocked(config: config, completionHandler: completionHandler)
                    return
                }
                guard let endpoint = WARPEndpoint.fromProviderConfiguration(config),
                      let family = IPAddressFamily(rawValue: config["family"] as? String ?? "ipv4") else {
                    throw WARPError.message("缺少节点配置。")
                }
                let kind = endpoint.kind
                var preferences = UserSettings(); preferences.addressFamily = family; preferences.tunnelProtocol = kind
                if let data = config["settings"] as? Data { preferences = try JSONDecoder().decode(UserSettings.self, from: data).validated() }
                guard preferences.addressFamily == family, endpoint.matches(preferences) else { throw WARPError.message("隧道设置与节点不匹配。") }
                let settingsStamp = SplitRuleLogStore.shared.settingsModDate()
                let indexStamp = SplitRuleLogStore.shared.compiledModDate()
                settingsOutcomeUnknown = false
        settingsGeneration &+= 1
        isApplyingSettingsOrSwitching = false
                let latest = try UserSettings.load()
                preferences.routing = latest.routing
                preferences.privacyMode = latest.privacyMode
                preferences.customDNS = latest.customDNS
                preferences.doNotSetDNS = latest.doNotSetDNS
                preferences.autoFailover = latest.autoFailover
                preferences.onDemandEnabled = latest.onDemandEnabled
                preferences.trafficStatsEnabled = latest.trafficStatsEnabled
                preferences.trafficDisplayPeriod = latest.trafficDisplayPeriod
                preferences.trafficBillingDay = latest.trafficBillingDay
                preferences.trafficSplitNetworkType = latest.trafficSplitNetworkType
                self.preferences = preferences
                guard let account = try KeychainAccountStore.forSettings(preferences).load(kind), account.isRegistered,
                      let cache = try NodeCacheStore().load(for: preferences), cache.canExport(for: account, family: family),
                      cache.results.contains(where: { $0.endpoint == endpoint }) else {
                    throw WARPError.message("注册身份或节点缓存无效，请打开应用自动更新。")
                }
                selected = endpoint
                let buildNum = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") ?? "?"
                Diagnostics.record("start build=\(buildNum) endpoint=\(endpoint.id) engine=rust-v4", process: "tunnel")

                let isCellularStart = self.defaultPath?.isExpensive ?? false
                let mtu = preferences.effectiveMTU(for: family, isWiFi: !isCellularStart)
                let policy = try ProviderRoutingPolicy.load(mode: preferences.routing.mode, verifyDigest: false)
                let routePlan = try TunnelNetworkSettings.makeNativeL3Plan(endpoint: endpoint, account: account, mtu: mtu,
                    preferences: preferences, policy: policy, useL4FakeIP: true)
                let settings = routePlan.settings
                applyNetworkSettings(settings) { [weak self] result in
                    guard let self else {
                        completionHandler(WARPError.message("隧道已释放。"))
                        return
                    }
                    switch result {
                    case .failure(let error):
                        self.cleanup()
                        Diagnostics.record("start failed: \(error.localizedDescription)", process: "tunnel")
                        completionHandler(error)
                    case .success:
                        self.finishStartTunnelLocked(
                            config: config,
                            endpoint: endpoint,
                            family: family,
                            preferences: preferences,
                            account: account,
                            cache: cache,
                            mtu: mtu,
                            policy: policy,
                            routePlan: routePlan,
                            indexStamp: indexStamp,
                            settingsStamp: settingsStamp,
                            completionHandler: completionHandler
                        )
                    }
                }
            } catch {
                cleanup()
                Diagnostics.record("start failed: \(error.localizedDescription)", process: "tunnel")
                completionHandler(error)
            }
        }
    }

    private func startGLaDOSTunnelLocked(
        config: [String: Any],
        completionHandler: @escaping (Error?) -> Void
    ) throws {
        var preferences = UserSettings()
        if let data = config["settings"] as? Data {
            preferences = try JSONDecoder().decode(UserSettings.self, from: data).validated()
        }
        let settingsStamp = SplitRuleLogStore.shared.settingsModDate()
        let indexStamp = SplitRuleLogStore.shared.compiledModDate()
        settingsOutcomeUnknown = false
        settingsGeneration &+= 1
        isApplyingSettingsOrSwitching = false
        let latest = try UserSettings.load()
        preferences.routing = latest.routing
        preferences.privacyMode = latest.privacyMode
        preferences.customDNS = latest.customDNS
        preferences.doNotSetDNS = latest.doNotSetDNS
        preferences.autoFailover = latest.autoFailover
        preferences.onDemandEnabled = latest.onDemandEnabled
        preferences.trafficStatsEnabled = latest.trafficStatsEnabled
        preferences.trafficDisplayPeriod = latest.trafficDisplayPeriod
        preferences.trafficBillingDay = latest.trafficBillingDay
        preferences.trafficSplitNetworkType = latest.trafficSplitNetworkType
        self.preferences = preferences

        let gladosNode: AnyTLSNode
        if let nodeData = config["gladosNode"] as? Data,
           let decoded = try? JSONDecoder().decode(AnyTLSNode.self, from: nodeData) {
            gladosNode = decoded
        } else if let targetID = preferences.selectedGLaDOSNodeID,
                  let found = GLaDOSSubscriptionStore().allNodes().first(where: { $0.id == targetID }) {
            gladosNode = found
        } else if let first = GLaDOSSubscriptionStore().allNodes().first {
            gladosNode = first
        } else {
            throw WARPError.message("未找到可用的 GLaDOS AnyTLS 节点，请先导入订阅。")
        }

        selected = nil
        activeAccount = nil
        activeGLaDOSNode = gladosNode
        let buildNum = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") ?? "?"
        Diagnostics.record("start build=\(buildNum) endpoint=glados:\(gladosNode.tag) engine=rust-v4-anytls", process: "tunnel")

        let isCellularStart = self.defaultPath?.isExpensive ?? false
        let mtu = preferences.effectiveMTU(for: preferences.addressFamily, isWiFi: !isCellularStart)
        let policy = try ProviderRoutingPolicy.load(mode: preferences.routing.mode, verifyDigest: false)
        let routePlan = try TunnelNetworkSettings.makeAnyTLSNativeL3Plan(
            node: gladosNode, mtu: mtu, preferences: preferences, policy: policy, useL4FakeIP: true
        )
        applyNetworkSettings(routePlan.settings) { [weak self] result in
            guard let self else {
                completionHandler(WARPError.message("隧道已释放。"))
                return
            }
            switch result {
            case .failure(let error):
                self.cleanup()
                Diagnostics.record("start glados failed: \(error.localizedDescription)", process: "tunnel")
                completionHandler(error)
            case .success:
                self.finishStartGLaDOSTunnelLocked(
                    node: gladosNode,
                    preferences: preferences,
                    mtu: mtu,
                    policy: policy,
                    routePlan: routePlan,
                    indexStamp: indexStamp,
                    settingsStamp: settingsStamp,
                    completionHandler: completionHandler
                )
            }
        }
    }

    private func finishStartGLaDOSTunnelLocked(
        node: AnyTLSNode,
        preferences: UserSettings,
        mtu: Int,
        policy: ProviderRoutingPolicy,
        routePlan: TunnelRoutePlan,
        indexStamp: Date?,
        settingsStamp: Date?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        do {
            installedSettings = routePlan.settings
            activeRouteMode = routePlan.mode
            activeIncludedRoutes = routePlan.includedCount
            activeExcludedRoutes = routePlan.excludedCount
            activeAccount = nil
            activeGLaDOSNode = node
            activePolicy = policy
            appliedMTU = mtu
            tunOpenCount += 1

            lastFlushedSessionRx = 0
            lastFlushedSessionTx = 0
            cachedTrafficStats = TrafficStatsStore.shared.load()
            hasUnpersistedTrafficBytes = false
            lastTrafficResetToken = TrafficStatsStore.shared.readResetToken()
            lastTrafficResetTokenModDate = TrafficStatsStore.shared.resetTokenModDate()
            lastTrafficFlushUptime = 0
            lastFlushedLogVersion = 0
            lastLogFlushUptime = 0
            TunnelSwitchCommandStore.shared.clearAll()
            lastClearToken = SplitRuleLogStore.shared.readClearToken()
            lastClearTokenModDate = SplitRuleLogStore.shared.clearTokenModDate()
            lastCompiledModDate = indexStamp
            lastSettingsModDate = settingsStamp
            isSleeping = false
            lastSameTypePathReconnectUptime = 0
            watchdogLastTxPackets = 0
            watchdogLastRxPackets = 0
            watchdogStallSinceUptime = nil
            watchdogLastFailoverUptime = 0
            watchdogFailedEndpoints.reset()

            let engine = RustV4Tunnel(provider: self)
            engine.configureMTU(mtu)
            engine.configurePrivacy(preferences: preferences)
            engine.installPolicy(policy, preferences: preferences)
            try engine.start(anyTLSNode: node)
            nativeL3 = engine
            lastDirectRouteVersion = engine.directRouteVersion()
            lastDirectRouteRefreshUptime = 0
            startTrafficFlushTimer()
            startMaintenanceTimer()
            startSwitchDirectoryWatcher()
            lastPathStatus = self.defaultPath?.status ?? .unsatisfied
            lastPathExpensive = self.defaultPath?.isExpensive
            lastObservedPath = self.defaultPath
            defaultPathObs?.invalidate()
            defaultPathObs = self.observe(\.defaultPath, options: [.new]) { [weak self] provider, _ in
                guard let self, let path = provider.defaultPath else { return }
                self.queue.async {
                    let prevStatus = self.lastPathStatus
                    let prevExpensive = self.lastPathExpensive
                    let prevPath = self.lastObservedPath
                    self.lastPathStatus = path.status
                    self.lastPathExpensive = path.isExpensive
                    self.lastObservedPath = path
                    guard path.status == .satisfied else { return }
                    let recoveredFromOffline = prevStatus != .invalid && prevStatus != .satisfied
                    let interfaceTypeChanged = prevExpensive != nil && prevExpensive != path.isExpensive
                    let sameTypePathChanged: Bool
                    if let prevPath, !recoveredFromOffline, !interfaceTypeChanged, !prevPath.isEqual(to: path) {
                        let now = ProcessInfo.processInfo.systemUptime
                        sameTypePathChanged = (now - self.lastSameTypePathReconnectUptime) >= 2.0
                        if sameTypePathChanged { self.lastSameTypePathReconnectUptime = now }
                    } else {
                        sameTypePathChanged = false
                    }
                    if recoveredFromOffline || interfaceTypeChanged || sameTypePathChanged {
                        let reason = (interfaceTypeChanged || sameTypePathChanged) ? "interfaceSwitch" : "pathRecovered"
                        self.pathDebounceItem?.cancel()
                        let work = DispatchWorkItem { [weak self] in
                            guard let self, !self.isSleeping, let curPath = self.defaultPath, curPath.status == .satisfied else { return }
                            self.nativeL3?.reconnectForWake(reason: reason, isExpensive: curPath.isExpensive)
                        }
                        self.pathDebounceItem = work
                        self.queue.asyncAfter(deadline: .now() + .milliseconds(500), execute: work)
                    }
                }
            }
            started = Date()
            let placeholderEP = WARPEndpoint.placeholder(for: preferences)
            var state = ActiveTunnelState(
                sessionID: (protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerConfiguration?["sessionID"].flatMap { ($0 as? String).flatMap(UUID.init(uuidString:)) } ?? UUID(),
                startedAt: started ?? Date(),
                endpoint: placeholderEP,
                settings: preferences,
                automatic: false
            )
            state.tunOpenCount = tunOpenCount
            state.routingRevision = policy.revision
            state.gladosNodeID = node.id
            state.gladosNodeName = node.localizedDisplayName
            state.gladosServer = node.server
            state.gladosPort = node.port
            try? runtimeStore.save(state)
            runtimeState = state
            runningCache = nil
            Diagnostics.record("tunnel started core=Rust-lwIP-V4-AnyTLS mtu=\(mtu) node=\(node.tag) routing=\(preferences.routing.mode.rawValue) route=\(routePlan.mode.summary) included=\(routePlan.includedCount) excluded=\(routePlan.excludedCount)", process: "tunnel")
            completionHandler(nil)
        } catch {
            cleanup()
            Diagnostics.record("start glados failed: \(error.localizedDescription)", process: "tunnel")
            completionHandler(error)
        }
    }

    private func finishStartTunnelLocked(
        config: [String: Any],
        endpoint: WARPEndpoint,
        family: IPAddressFamily,
        preferences: UserSettings,
        account: WARPAccount,
        cache: NodeCache,
        mtu: Int,
        policy: ProviderRoutingPolicy,
        routePlan: TunnelRoutePlan,
        indexStamp: Date?,
        settingsStamp: Date?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        do {
                installedSettings = routePlan.settings
                activeRouteMode = routePlan.mode
                activeIncludedRoutes = routePlan.includedCount
                activeExcludedRoutes = routePlan.excludedCount
                activeAccount = account
                activePolicy = policy
                appliedMTU = mtu
                tunOpenCount += 1

                lastFlushedSessionRx = 0
                lastFlushedSessionTx = 0
                cachedTrafficStats = TrafficStatsStore.shared.load()
                hasUnpersistedTrafficBytes = false
                lastTrafficResetToken = TrafficStatsStore.shared.readResetToken()
                lastTrafficResetTokenModDate = TrafficStatsStore.shared.resetTokenModDate()
                lastTrafficFlushUptime = 0
                lastFlushedLogVersion = 0
                lastLogFlushUptime = 0
                TunnelSwitchCommandStore.shared.clearAll()
                lastClearToken = SplitRuleLogStore.shared.readClearToken()
                lastClearTokenModDate = SplitRuleLogStore.shared.clearTokenModDate()
                lastCompiledModDate = indexStamp
                lastSettingsModDate = settingsStamp
                isSleeping = false
                lastSameTypePathReconnectUptime = 0
                watchdogLastTxPackets = 0
                watchdogLastRxPackets = 0
                watchdogStallSinceUptime = nil
                watchdogLastFailoverUptime = 0
                watchdogFailedEndpoints.reset()
                if let initialFailed = config["failedEndpointIDs"] as? [String], !initialFailed.isEmpty {
                    watchdogFailedEndpoints.markFailed(initialFailed, now: ProcessInfo.processInfo.systemUptime, excluding: endpoint.id)
                }
                let engine = RustV4Tunnel(provider: self)
                engine.configureMTU(mtu)
                engine.configurePrivacy(preferences: preferences)
                engine.installPolicy(policy, preferences: preferences)
                try engine.start(endpoint: endpoint, account: account)
                nativeL3 = engine
                lastDirectRouteVersion = engine.directRouteVersion()
                lastDirectRouteRefreshUptime = 0
                startTrafficFlushTimer()
                startMaintenanceTimer()
                startSwitchDirectoryWatcher()
                lastPathStatus = self.defaultPath?.status ?? .unsatisfied
                lastPathExpensive = self.defaultPath?.isExpensive
                lastObservedPath = self.defaultPath
                defaultPathObs?.invalidate()
                defaultPathObs = self.observe(\.defaultPath, options: [.new]) { [weak self] provider, _ in
                    guard let self, let path = provider.defaultPath else { return }
                    self.queue.async {
                        let prevStatus = self.lastPathStatus
                        let prevExpensive = self.lastPathExpensive
                        let prevPath = self.lastObservedPath
                        self.lastPathStatus = path.status
                        self.lastPathExpensive = path.isExpensive
                        self.lastObservedPath = path
                        guard path.status == .satisfied else { return }
                        let recoveredFromOffline = prevStatus != .invalid && prevStatus != .satisfied
                        let interfaceTypeChanged = prevExpensive != nil && prevExpensive != path.isExpensive
                        let sameTypePathChanged: Bool
                        if let prevPath, !recoveredFromOffline, !interfaceTypeChanged, !prevPath.isEqual(to: path) {
                            let now = ProcessInfo.processInfo.systemUptime
                            sameTypePathChanged = (now - self.lastSameTypePathReconnectUptime) >= 2.0
                            if sameTypePathChanged { self.lastSameTypePathReconnectUptime = now }
                        } else {
                            sameTypePathChanged = false
                        }
                        if recoveredFromOffline || interfaceTypeChanged || sameTypePathChanged {
                            let reason = (interfaceTypeChanged || sameTypePathChanged) ? "interfaceSwitch" : "pathRecovered"
                            self.pathDebounceItem?.cancel()
                            let work = DispatchWorkItem { [weak self] in
                                guard let self, !self.isSleeping, let curPath = self.defaultPath, curPath.status == .satisfied else { return }
                                // One-way MTU downshift (e.g. Wi-Fi 1380 -> Cellular 1280) to prevent fragmentation loss;
                                // never disrupt active flows when moving Cellular -> Wi-Fi.
                                if curPath.isExpensive, let currentMTU = self.appliedMTU {
                                    let desiredMTU = self.preferences.effectiveMTU(for: self.preferences.addressFamily, isWiFi: false)
                                    if !self.isApplyingSettingsOrSwitching, currentMTU > desiredMTU, let state = self.runtimeState, let account = self.activeAccount, let engine = self.nativeL3 {
                                        engine.configureMTU(desiredMTU)
                                        if let nextPlan = try? TunnelNetworkSettings.makeNativeL3Plan(
                                            endpoint: state.endpoint, account: account, mtu: desiredMTU,
                                            preferences: self.preferences, policy: self.activePolicy,
                                            dynamicDirectIPv4s: engine.directRouteIPs(), useL4FakeIP: true
                                        ) {
                                            self.applyNetworkSettings(nextPlan.settings) { [weak self] result in
                                                guard let self else { return }
                                                switch result {
                                                case .success:
                                                    self.installedSettings = nextPlan.settings
                                                    self.activeRouteMode = nextPlan.mode
                                                    self.activeIncludedRoutes = nextPlan.includedCount
                                                    self.activeExcludedRoutes = nextPlan.excludedCount
                                                    self.appliedMTU = desiredMTU
                                                    Diagnostics.record("MTU downshifted \(currentMTU) -> \(desiredMTU) on cellular switch", process: "tunnel")
                                                case .failure(let error):
                                                    Diagnostics.record("MTU downshift failed: \(error.localizedDescription)", process: "tunnel")
                                                }
                                            }
                                        }
                                    }
                                }
                                self.nativeL3?.reconnectForWake(reason: reason, isExpensive: curPath.isExpensive)
                            }
                            self.pathDebounceItem = work
                            self.queue.asyncAfter(deadline: .now() + .milliseconds(500), execute: work)
                        }
                    }
                }

                let startedAt = Date()
                started = startedAt
                var state = ActiveTunnelState(sessionID: (config["sessionID"] as? String).flatMap(UUID.init(uuidString:)) ?? UUID(),
                    startedAt: startedAt, endpoint: endpoint, settings: preferences, automatic: config["automatic"] as? Bool ?? true)
                state.tunOpenCount = tunOpenCount
                state.routingRevision = policy.revision
                try runtimeStore.save(state)
                runtimeState = state
                runningCache = cache
                let rssMB = Self.processMemoryFootprint() / 1_048_576
                Diagnostics.record("tunnel started core=Rust-lwIP-V4 mtu=\(mtu) routing=\(preferences.routing.mode.rawValue) route=\(routePlan.mode.summary) included=\(routePlan.includedCount) excluded=\(routePlan.excludedCount) rss=\(rssMB)MiB", process: "tunnel")
                completionHandler(nil)
            } catch {
                cleanup()
                Diagnostics.record("start failed: \(error.localizedDescription)", process: "tunnel")
                completionHandler(error)
            }
    }

    private func startTrafficFlushTimer() {
        trafficFlushTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 30, repeating: 30, leeway: .seconds(5))
        timer.setEventHandler { [weak self] in
            guard let self, !self.isSleeping else { return }
            if let s = self.nativeL3?.snapshot(),
               s.rxBytes == self.lastFlushedSessionRx,
               s.txBytes == self.lastFlushedSessionTx,
               !self.hasUnpersistedTrafficBytes {
                return
            }
            _ = self.currentTrafficStats(persist: true)
        }
        timer.resume()
        trafficFlushTimer = timer
    }

    private func startMaintenanceTimer(intervalMs: Int = 2_000) {
        maintenanceTimer?.cancel()
        guard !isSleeping else {
            maintenanceTimer = nil
            return
        }
        maintenanceIntervalMs = intervalMs
        let leewayMs = intervalMs <= 2_000 ? 300 : 2_000
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .milliseconds(intervalMs), repeating: .milliseconds(intervalMs), leeway: .milliseconds(leewayMs))
        timer.setEventHandler { [weak self] in
            self?.runMaintenanceTick()
        }
        timer.resume()
        maintenanceTimer = timer
    }

    private func runMaintenanceTick() {
        guard !isSleeping, let nativeL3 else { return }
        maintenanceTickCount &+= 1

        // 0. Process pending App Group hot-switch requests
        processPendingFileSwitchRequest()

        let logViewerActive = SplitRuleLogStore.shared.isViewerActive()
        let statsViewerActive = TrafficStatsStore.shared.isViewerActive()

        // 1. Honor cross-process clear token before flushing logs (stat()-gated to avoid 2s disk reads)
        let clearMod = SplitRuleLogStore.shared.clearTokenModDate()
        var clearTokenChanged = false
        if clearMod != lastClearTokenModDate {
            lastClearTokenModDate = clearMod
            let currentToken = SplitRuleLogStore.shared.readClearToken()
            if currentToken != lastClearToken {
                lastClearToken = currentToken
                clearTokenChanged = true
            }
        }
        if clearTokenChanged {
            nativeL3.clearRoutingLogs()
            lastFlushedLogVersion = nativeL3.routingLogVersion()
            SplitRuleLogStore.shared.saveSnapshot(.empty)
        } else {
            // 2. Dual-rate dirty log flush (0.8s when SplitRuleLogView is open; 5.0s lazy background flush)
            let ver = nativeL3.routingLogVersion()
            if ver != lastFlushedLogVersion {
                let now = ProcessInfo.processInfo.systemUptime
                let interval: TimeInterval = logViewerActive ? 0.8 : 5.0
                if now - lastLogFlushUptime >= interval {
                    let snapshot = nativeL3.routingLogSnapshot()
                    SplitRuleLogStore.shared.saveSnapshot(snapshot)
                    lastFlushedLogVersion = ver
                    lastLogFlushUptime = now
                }
            }
        }

        // 2.5 Dual-rate traffic flush & reset-token sync (stat()-gated; 2s when viewer active, 30s in background)
        let resetMod = TrafficStatsStore.shared.resetTokenModDate()
        var resetTokenChanged = false
        var newResetToken: String?
        if resetMod != lastTrafficResetTokenModDate {
            lastTrafficResetTokenModDate = resetMod
            let currentResetToken = TrafficStatsStore.shared.readResetToken()
            if currentResetToken != lastTrafficResetToken {
                resetTokenChanged = true
                newResetToken = currentResetToken
            }
        }
        if resetTokenChanged {
            syncTrafficResetToken(newResetToken)
        } else if statsViewerActive {
            let now = ProcessInfo.processInfo.systemUptime
            if now - lastTrafficFlushUptime >= 1.8 {
                _ = currentTrafficStats(persist: true)
                lastTrafficFlushUptime = now
            }
        }

        // 3. Lightweight stat()-only check for split rules or mode updates
        if maintenanceIntervalMs >= 10_000 || maintenanceTickCount % 2 == 0 {
            checkAndApplyExternalRoutingChanges()
        }

        // 3.5 Throttled dynamic direct-route refresh for split(FINAL=.proxy) without strict mode
        if case .split(let index) = activePolicy,
           index.finalAction == .proxy,
           preferences.privacyMode != .strict,
           !settingsOutcomeUnknown,
           !isApplyingSettingsOrSwitching,
           let account = activeAccount,
           let currentEndpoint = selected {
            let directVer = nativeL3.directRouteVersion()
            let delta = directVer &- lastDirectRouteVersion
            let now = ProcessInfo.processInfo.systemUptime
            if delta >= 8 && (now - lastDirectRouteRefreshUptime >= 60.0) {
                let learned = nativeL3.directRouteIPs()
                if learned.count >= 8 {
                    let isCellular = lastPathExpensive ?? (defaultPath?.isExpensive ?? false)
                    let mtu = appliedMTU ?? preferences.effectiveMTU(for: preferences.addressFamily, isWiFi: !isCellular)
                    if let plan = try? TunnelNetworkSettings.makeNativeL3Plan(
                        endpoint: currentEndpoint, account: account, mtu: mtu,
                        preferences: preferences, policy: activePolicy,
                        dynamicDirectIPv4s: learned, useL4FakeIP: true
                    ) {
                        isApplyingSettingsOrSwitching = true
                        applyNetworkSettings(plan.settings) { [weak self] result in
                            guard let self else { return }
                            self.isApplyingSettingsOrSwitching = false
                            self.lastDirectRouteRefreshUptime = ProcessInfo.processInfo.systemUptime
                            switch result {
                            case .success:
                                self.lastDirectRouteVersion = directVer
                                self.installedSettings = plan.settings
                                self.activeRouteMode = plan.mode
                                self.activeIncludedRoutes = plan.includedCount
                                self.activeExcludedRoutes = plan.excludedCount
                                Diagnostics.record("dynamic direct routes refreshed count=\(learned.count) mode=\(plan.mode.summary)", process: "tunnel")
                            case .failure(let error):
                                Diagnostics.record("dynamic direct routes refresh failed: \(error.localizedDescription)", process: "tunnel")
                            }
                        }
                    }
                }
            }
        }

        // 4. In-extension blackhole watchdog (TX rising + 0 RX for >= 8s -> auto-failover without main app)
        let health = nativeL3.healthSnapshot()
        checkBlackholeWatchdog(health: health)
        recordPeriodicHealthIfNeeded(nativeL3: nativeL3)

        // 5. Adaptive timer scaling: 2s when active or UI viewer open, 15s when idle in background
        let desiredInterval = (health.isRecentlyActive || logViewerActive || statsViewerActive) ? 2_000 : 15_000
        if desiredInterval != maintenanceIntervalMs {
            startMaintenanceTimer(intervalMs: desiredInterval)
        }
    }

    private func startSwitchDirectoryWatcher() {
        switchDirWatcher?.cancel()
        switchDirWatcher = nil
        guard let dir = try? TunnelSwitchCommandStore.shared.switchDirectoryURL() else { return }
        let fd = open(dir.path, O_EVTONLY)
        guard fd >= 0 else { return }
        let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: [.write, .rename], queue: queue)
        source.setEventHandler { [weak self] in
            self?.processPendingFileSwitchRequest()
        }
        source.setCancelHandler {
            Darwin.close(fd)
        }
        source.resume()
        switchDirWatcher = source
    }

    private func processPendingFileSwitchRequest() {
        guard !isSleeping, nativeL3 != nil, let req = TunnelSwitchCommandStore.shared.loadRequest() else { return }
        TunnelSwitchCommandStore.shared.removeRequest(id: req.id)
        switchNode(req) { [weak self] result in
            guard let self else { return }
            let reply: TunnelSwitchReply
            switch result {
            case .success(let state):
                reply = TunnelSwitchReply(requestID: req.id, success: true, state: state, error: nil)
            case .failure(let error):
                let fatal = (error as? TunnelSwitchFailure)?.restored == false
                reply = TunnelSwitchReply(requestID: req.id, success: false, state: fatal ? nil : self.runtimeState, error: error.localizedDescription)
                Diagnostics.record("file hot switch failed restored=\(!fatal): \(error.localizedDescription)", process: "tunnel")
                if fatal { self.cancelTunnelOnce(error) }
            }
            TunnelSwitchCommandStore.shared.writeReply(reply)
        }
    }

    private func recordPeriodicHealthIfNeeded(nativeL3: RustV4Tunnel) {
        let now = ProcessInfo.processInfo.systemUptime
        let errStats = nativeL3.errorStats()
        let rssMB = Self.processMemoryFootprint() / 1_048_576
        if errStats.anomalyCountersEqualKey != lastReportedErrorStats.anomalyCountersEqualKey && (now - lastHealthAnomalyLogUptime) >= 30.0 {
            lastReportedErrorStats = errStats
            lastHealthAnomalyLogUptime = now
            let details = nativeL3.drainErrorLogs().suffix(4).map { "[\($0.category): \($0.detail)]" }.joined(separator: " ")
            let detailSuffix = details.isEmpty ? "" : " details=\(details)"
            Diagnostics.record("engine anomaly \(errStats.summaryString) rss=\(rssMB)MiB\(detailSuffix)", process: "tunnel")
        }
        if rssMB >= 35 && (now - lastRSSAlertUptime) >= 60.0 {
            lastRSSAlertUptime = now
            Diagnostics.record("tunnel memory high rss=\(rssMB)MiB", process: "tunnel")
        }
        if (now - lastHealthSnapshotSaveUptime) >= 60.0 {
            lastHealthSnapshotSaveUptime = now
            let snap = nativeL3.snapshot()
            let ep = runtimeState?.endpoint.id ?? activeGLaDOSNode.map { "glados:\($0.tag)" } ?? "-"
            Diagnostics.saveLastTunnelSnapshot("endpoint=\(ep) in=\(snap.packetsFromSystem) out=\(snap.packetsToSystem) tx=\(snap.txBytes)B rx=\(snap.rxBytes)B rss=\(rssMB)MiB \(errStats.telemetryString) errors=\(errStats.summaryString)")
        }
    }

    private func checkBlackholeWatchdog(health: RustV4Tunnel.HealthSnapshot) {
        guard activeGLaDOSNode == nil else {
            watchdogStallSinceUptime = nil
            return
        }
        guard !isSleeping, !settingsOutcomeUnknown,
              let current = runtimeState,
              defaultPath?.status == .satisfied else {
            watchdogStallSinceUptime = nil
            return
        }
        let now = ProcessInfo.processInfo.systemUptime
        if health.rxPackets > watchdogLastRxPackets {
            watchdogLastRxPackets = health.rxPackets
            watchdogLastTxPackets = health.txPackets
            watchdogStallSinceUptime = nil
            return
        }
        guard health.txPackets > watchdogLastTxPackets else { return }
        watchdogLastTxPackets = health.txPackets
        if watchdogStallSinceUptime == nil {
            watchdogStallSinceUptime = now
            watchdogTxAtStallStart = health.txPackets
            return
        }
        let txDeltaSinceStall = health.txPackets >= watchdogTxAtStallStart ? (health.txPackets - watchdogTxAtStallStart) : 0
        guard let stallSince = watchdogStallSinceUptime,
              txDeltaSinceStall >= 6,
              now - stallSince >= 12.0,
              now - watchdogLastFailoverUptime >= 30.0 else { return }
        if current.automatic && preferences.autoFailover {
            performInExtensionFailover(now: now, current: current)
        } else {
            // Manual node mode (or autoFailover disabled): rebuild UDP socket in place to escape NAT/carrier blackhole.
            watchdogStallSinceUptime = nil
            watchdogLastFailoverUptime = now
            nativeL3?.reconnectForWake(reason: "manual-blackhole", isExpensive: defaultPath?.isExpensive)
            Diagnostics.record("in-extension manual blackhole UDP reconnect endpoint=\(current.endpoint.id)", process: "tunnel")
        }
    }

    private func performInExtensionFailover(now: TimeInterval, current: ActiveTunnelState) {
        guard let account = activeAccount else { return }
        if let fresh = try? NodeCacheStore().load(for: preferences),
           fresh.canExport(for: account, family: preferences.addressFamily),
           !fresh.results.isEmpty {
            runningCache = fresh
        }
        guard let cache = runningCache else { return }
        let currentID = current.endpoint.id
        guard let nextEndpoint = watchdogFailedEndpoints.selectFailoverCandidate(
            in: cache.results.map(\.endpoint),
            current: current.endpoint,
            preferences: preferences,
            now: now
        ) else {
            return
        }
        watchdogStallSinceUptime = nil
        watchdogLastFailoverUptime = now
        guard !isApplyingSettingsOrSwitching else { return }
        let nextState = current.selecting(nextEndpoint, automatic: true, requestID: UUID(), settings: preferences)
        commit(nextState, policy: activePolicy, targetAccount: account) { [weak self] result in
            switch result {
            case .success:
                Diagnostics.record("in-extension blackhole failover \(currentID) -> \(nextEndpoint.id)", process: "tunnel")
            case .failure(let error):
                Diagnostics.record("in-extension blackhole failover failed: \(error.localizedDescription)", process: "tunnel")
                if (error as? TunnelSwitchFailure)?.restored == false { self?.cancelTunnelOnce(error) }
            }
        }
    }

    private func checkAndApplyExternalRoutingChanges() {
        if let gladosNode = activeGLaDOSNode {
            guard !settingsOutcomeUnknown, !isApplyingSettingsOrSwitching, let nativeL3 else { return }
            let compiledMod = SplitRuleLogStore.shared.compiledModDate()
            let settingsMod = SplitRuleLogStore.shared.settingsModDate()
            let shouldCheckHeader = preferences.routing.mode == .split
                && (compiledMod != lastCompiledModDate || maintenanceTickCount % 15 == 0)
            let headerChanged = shouldCheckHeader && (try? SplitRuleStore.shared.currentRevision()) != activePolicy.revision
            guard headerChanged || compiledMod != lastCompiledModDate || settingsMod != lastSettingsModDate else { return }
            if let latest = try? UserSettings.load() {
                var desired = preferences
                desired.routing = latest.routing
                desired.privacyMode = latest.privacyMode
                desired.customDNS = latest.customDNS
                desired.doNotSetDNS = latest.doNotSetDNS
                desired.trafficStatsEnabled = latest.trafficStatsEnabled
                if let policy = try? ProviderRoutingPolicy.load(mode: desired.routing.mode, verifyDigest: false) {
                    let isCellular = lastPathExpensive ?? (defaultPath?.isExpensive ?? false)
                    let mtu = appliedMTU ?? desired.effectiveMTU(for: desired.addressFamily, isWiFi: !isCellular)
                    if let plan = try? TunnelNetworkSettings.makeAnyTLSNativeL3Plan(
                        node: gladosNode, mtu: mtu, preferences: desired, policy: policy,
                        dynamicDirectIPv4s: nativeL3.directRouteIPs(), useL4FakeIP: true
                    ) {
                        isApplyingSettingsOrSwitching = true
                        applyNetworkSettings(plan.settings) { [weak self] result in
                            guard let self else { return }
                            self.isApplyingSettingsOrSwitching = false
                            if case .success = result {
                                self.preferences = desired
                                self.activePolicy = policy
                                self.installedSettings = plan.settings
                                self.activeRouteMode = plan.mode
                                self.activeIncludedRoutes = plan.includedCount
                                self.activeExcludedRoutes = plan.excludedCount
                                nativeL3.configurePrivacy(preferences: desired)
                                nativeL3.installPolicy(policy, preferences: desired)
                            }
                            self.lastCompiledModDate = compiledMod
                            self.lastSettingsModDate = settingsMod
                        }
                    }
                }
            }
            return
        }
        guard !settingsOutcomeUnknown, !isApplyingSettingsOrSwitching, let current = runtimeState else { return }
        let compiledMod = SplitRuleLogStore.shared.compiledModDate()
        let settingsMod = SplitRuleLogStore.shared.settingsModDate()
        do {
            // Gate 40-byte header reads on mtime change with a low-frequency fallback (~30s active)
            // to catch same-second atomic replacements without opening policy-v1.idx every 2s.
            let shouldCheckHeader = preferences.routing.mode == .split
                && (compiledMod != lastCompiledModDate || maintenanceTickCount % 15 == 0)
            let headerChanged = shouldCheckHeader && (try? SplitRuleStore.shared.currentRevision()) != activePolicy.revision
            guard headerChanged || compiledMod != lastCompiledModDate || settingsMod != lastSettingsModDate else { return }
            let latest = try UserSettings.load()
            var desired = preferences
            desired.routing = latest.routing
            desired.privacyMode = latest.privacyMode
            desired.customDNS = latest.customDNS
            desired.doNotSetDNS = latest.doNotSetDNS
            desired.autoFailover = latest.autoFailover
            desired.trafficStatsEnabled = latest.trafficStatsEnabled
            desired.trafficDisplayPeriod = latest.trafficDisplayPeriod
            desired.trafficBillingDay = latest.trafficBillingDay
            desired.trafficSplitNetworkType = latest.trafficSplitNetworkType
            let policy = try headerChanged ? ProviderRoutingPolicy.load(mode: desired.routing.mode, verifyDigest: false) : policyForUpdate(desired.routing, indexStamp: compiledMod)
            if current.settings != desired || current.routingRevision != policy.revision {
                let next = ActiveTunnelState(sessionID: current.sessionID, startedAt: current.startedAt,
                    endpoint: current.endpoint, settings: desired, automatic: current.automatic,
                    revision: current.revision + 1, lastRequestID: current.lastRequestID,
                    tunOpenCount: current.tunOpenCount, routingRevision: policy.revision)
                commit(next, policy: policy) { [weak self] result in
                    guard let self else { return }
                    switch result {
                    case .success:
                        self.lastCompiledModDate = compiledMod
                        self.lastSettingsModDate = settingsMod
                    case .failure(let error):
                        if (error as? TunnelSwitchFailure)?.restored == false { self.cancelTunnelOnce(error) }
                        Diagnostics.record("auto-reload routing failed: \(error.localizedDescription)", process: "tunnel")
                    }
                }
            } else {
                lastCompiledModDate = compiledMod
                lastSettingsModDate = settingsMod
            }
        } catch {
            if (error as? TunnelSwitchFailure)?.restored == false { cancelTunnelWithError(error) }
            Diagnostics.record("auto-reload routing failed: \(error.localizedDescription)", process: "tunnel")
        }
    }

    private func policyForUpdate(_ desired: RoutingPreferences, indexStamp: Date?) throws -> ProviderRoutingPolicy {
        if desired.mode == preferences.routing.mode && (desired.mode == .global || indexStamp == lastCompiledModDate) {
            return activePolicy
        }
        return try ProviderRoutingPolicy.load(mode: desired.mode, verifyDigest: false)
    }

    private func syncTrafficResetToken(_ token: String?) {
        lastTrafficResetToken = token
        let s = nativeL3?.snapshot()
        lastFlushedSessionRx = s?.rxBytes ?? 0
        lastFlushedSessionTx = s?.txBytes ?? 0
        cachedTrafficStats = TrafficStatsStore.shared.load()
        hasUnpersistedTrafficBytes = false
    }

    @discardableResult
    private func currentTrafficStats(persist: Bool) -> TrafficStats {
        let resetMod = TrafficStatsStore.shared.resetTokenModDate()
        if resetMod != lastTrafficResetTokenModDate {
            lastTrafficResetTokenModDate = resetMod
            let currentResetToken = TrafficStatsStore.shared.readResetToken()
            if currentResetToken != lastTrafficResetToken {
                syncTrafficResetToken(currentResetToken)
            }
        }
        let s = nativeL3?.snapshot()
        let sessionRx = s?.rxBytes ?? 0
        let sessionTx = s?.txBytes ?? 0
        let rxDelta = sessionRx >= lastFlushedSessionRx ? sessionRx - lastFlushedSessionRx : 0
        let txDelta = sessionTx >= lastFlushedSessionTx ? sessionTx - lastFlushedSessionTx : 0
        lastFlushedSessionRx = sessionRx
        lastFlushedSessionTx = sessionTx
        cachedTrafficStats = cachedTrafficStats.normalized()
        if preferences.trafficStatsEnabled && (rxDelta > 0 || txDelta > 0) {
            let isCellular = lastPathExpensive ?? (defaultPath?.isExpensive ?? false)
            cachedTrafficStats.add(rxDelta: rxDelta, txDelta: txDelta, isCellular: isCellular)
            hasUnpersistedTrafficBytes = true
        }
        if persist && hasUnpersistedTrafficBytes {
            TrafficStatsStore.shared.save(cachedTrafficStats)
            hasUnpersistedTrafficBytes = false
        }
        return cachedTrafficStats
    }

    private func applyNetworkSettings(
        _ settings: NEPacketTunnelNetworkSettings,
        timeoutSeconds: TimeInterval = 6,
        completion: @escaping (Result<Void, Error>) -> Void
    ) {
        guard !settingsOutcomeUnknown else {
            completion(.failure(WARPError.message("上一次系统路由设置状态未知，须重新连接。")))
            return
        }
        settingsGeneration &+= 1
        let gen = settingsGeneration
        var settled = false
        let timeoutItem = DispatchWorkItem { [weak self] in
            guard let self, !settled, self.settingsGeneration == gen else { return }
            settled = true
            self.settingsOutcomeUnknown = true
            let timeoutError = WARPError.message("应用隧道网络设置超时。")
            Diagnostics.record("setTunnelNetworkSettings timed out (>\(Int(timeoutSeconds))s)", process: "tunnel")
            completion(.failure(timeoutError))
        }
        queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: timeoutItem)
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { return }
            self.queue.async { [weak self] in
                guard let self, !settled, self.settingsGeneration == gen else { return }
                settled = true
                timeoutItem.cancel()
                if let error {
                    completion(.failure(error))
                } else {
                    completion(.success(()))
                }
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async { [self] in
            Diagnostics.record("stop reason=\(reason.rawValue)", process: "tunnel")
            cleanup()
            completionHandler()
        }
    }

    private func cleanup() {
        pathDebounceItem?.cancel()
        pathDebounceItem = nil
        defaultPathObs?.invalidate()
        defaultPathObs = nil
        lastPathStatus = .invalid
        lastPathExpensive = nil
        lastObservedPath = nil
        lastSameTypePathReconnectUptime = 0
        watchdogStallSinceUptime = nil
        watchdogFailedEndpoints.reset()
        lastReportedErrorStats = .zero
        lastHealthAnomalyLogUptime = 0
        lastHealthSnapshotSaveUptime = 0
        lastRSSAlertUptime = 0
        trafficFlushTimer?.cancel()
        trafficFlushTimer = nil
        maintenanceTimer?.cancel()
        maintenanceTimer = nil
        _ = currentTrafficStats(persist: true)
        if let nativeL3, nativeL3.routingLogVersion() != lastFlushedLogVersion {
            SplitRuleLogStore.shared.saveSnapshot(nativeL3.routingLogSnapshot())
            lastFlushedLogVersion = nativeL3.routingLogVersion()
        }
        if let snap = nativeL3?.snapshot() {
            let rssMB = Self.processMemoryFootprint() / 1_048_576
            let errStats = nativeL3?.errorStats() ?? .zero
            let ep = runtimeState?.endpoint.id ?? "-"
            Diagnostics.record("tunnel stats in=\(snap.packetsFromSystem) out=\(snap.packetsToSystem) tx=\(snap.txBytes)B rx=\(snap.rxBytes)B rss=\(rssMB)MiB \(errStats.telemetryString) errors=\(errStats.summaryString)", process: "tunnel")
            Diagnostics.saveLastTunnelSnapshot("endpoint=\(ep) in=\(snap.packetsFromSystem) out=\(snap.packetsToSystem) tx=\(snap.txBytes)B rx=\(snap.rxBytes)B rss=\(rssMB)MiB \(errStats.telemetryString) errors=\(errStats.summaryString)")
        }
        nativeL3?.stop()
        nativeL3 = nil
        lastFlushedSessionRx = 0
        lastFlushedSessionTx = 0
        cachedTrafficStats = TrafficStats.empty()
        hasUnpersistedTrafficBytes = false
        TunnelSwitchCommandStore.shared.clearAll()
        if let runtimeState {
            try? runtimeStore.remove(sessionID: runtimeState.sessionID)
        }
        switchDirWatcher?.cancel()
        switchDirWatcher = nil
        settingsOutcomeUnknown = false
        installedSettings = nil; activeRouteMode = .global; activeIncludedRoutes = 1; activeExcludedRoutes = 0; activeAccount = nil; activeGLaDOSNode = nil; activePolicy = .global
        runtimeState = nil; runningCache = nil; tunOpenCount = 0; started = nil
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        queue.async { [self] in
            if messageData == Data("traffic".utf8) {
                // Zero disk I/O on 1-second foreground polling; disk persistence runs every 30s and on sleep/stop.
                let stats = currentTrafficStats(persist: false)
                let reply: [String: Any] = [
                    "today": stats.todayBytes,
                    "todayRx": stats.todayRxBytes,
                    "todayTx": stats.todayTxBytes,
                    "total": stats.totalBytes
                ]
                completionHandler?(try? JSONSerialization.data(withJSONObject: reply))
                return
            }
            if messageData == Data("wake".utf8) {
                nativeL3?.reconnectForWake(reason: "ipc-wake")
                completionHandler?(Data("ok".utf8))
                return
            }
            if messageData == Data("split_logs".utf8) {
                let snapshot = nativeL3?.routingLogSnapshot() ?? .empty
                completionHandler?(try? JSONEncoder().encode(snapshot))
                return
            }
            if messageData == Data("split_logs_clear".utf8) {
                nativeL3?.clearRoutingLogs()
                completionHandler?(Data("ok".utf8))
                return
            }
            if messageData != Data("status".utf8) {
                guard messageData.count <= 16 * 1024, let request = try? JSONDecoder().decode(TunnelSwitchRequest.self, from: messageData) else {
                    completionHandler?(try? JSONSerialization.data(withJSONObject: ["error": LocalizedText("无效的切换请求。").localized()])); return
                }
                switchNode(request) { [weak self] result in
                    guard let self else {
                        completionHandler?(nil)
                        return
                    }
                    let reply: TunnelSwitchReply
                    switch result {
                    case .success(let state):
                        reply = TunnelSwitchReply(requestID: request.id, success: true, state: state, error: nil)
                    case .failure(let error):
                        let fatal = (error as? TunnelSwitchFailure)?.restored == false
                        reply = TunnelSwitchReply(requestID: request.id, success: false, state: fatal ? nil : self.runtimeState, error: error.localizedDescription)
                        Diagnostics.record("hot switch failed restored=\(!fatal): \(error.localizedDescription)", process: "tunnel")
                        if fatal { self.cancelTunnelOnce(error) }
                    }
                    completionHandler?(try? JSONEncoder().encode(reply))
                }
                return
            }
            let s = nativeL3?.snapshot()
            var reply: [String: Any] = [
                "core": "Rust-lwIP-V4",
                "endpoint": selected?.id ?? activeGLaDOSNode.map { "glados:\($0.tag)" } ?? "",
                "family": selected?.family?.rawValue ?? (activeGLaDOSNode != nil ? preferences.addressFamily.rawValue : ""),
                "started": started?.timeIntervalSince1970 ?? 0,
                "mtu": appliedMTU ?? 0,
                "dnsIssued": !preferences.doNotSetDNS,
                "dnsLeakProtection": preferences.dnsLeakProtection,
                "privacyMode": preferences.privacyMode.rawValue,
                "routeMode": activeRouteMode.summary,
                "includedRoutes": activeIncludedRoutes,
                "excludedRoutes": activeExcludedRoutes,
                "packetsFromSystem": s?.packetsFromSystem ?? 0,
                "packetsToSystem": s?.packetsToSystem ?? 0,
                "memoryBytes": Self.processMemoryFootprint(),
                "engineErrors": nativeL3?.errorStats().summaryString ?? "none",
                "engineTelemetry": nativeL3?.errorStats().telemetryString ?? "",
                "logs": Diagnostics.read("tunnel")
            ]
            if let runtimeState, let data = try? JSONEncoder().encode(runtimeState), let object = try? JSONSerialization.jsonObject(with: data) {
                reply["runtime"] = object
            }
            completionHandler?(try? JSONSerialization.data(withJSONObject: reply))
        }
    }

    private func switchNode(_ request: TunnelSwitchRequest, completion: @escaping (Result<ActiveTunnelState, Error>) -> Void) {
        do {
            guard !settingsOutcomeUnknown, !isApplyingSettingsOrSwitching, let previous = runtimeState, nativeL3 != nil else {
                throw WARPError.message("隧道尚未就绪。")
            }
            try request.validate(current: previous)
            if previous.lastRequestID == request.id {
                completion(.success(previous))
                return
            }
            let target = request.endpoint
            var nextPreferences = preferences.forProtocol(target.kind).withCachePolicy(from: try? UserSettings.load())
            if let routing = request.routing { nextPreferences.routing = routing.preferences }
            guard let account = try KeychainAccountStore.forSettings(nextPreferences).load(target.kind) else {
                throw WARPError.message("目标协议或节点缓存已失效，请断开 VPN 后重新优选。")
            }
            let cache = try request.routing == nil ? NodeCacheStore().load(for: nextPreferences) : runningCache
            guard let cache,
                  cache.canExport(for: account, family: nextPreferences.addressFamily)
                  || request.usesMeasurementCache(cache, runningCache: runningCache, account: account, current: previous)
                  || cache.isValid(for: account, now: Date(), family: nextPreferences.addressFamily, settings: nextPreferences),
                  cache.results.contains(where: { $0.endpoint == target }) else {
                throw WARPError.message("目标协议或节点缓存已失效，请断开 VPN 后重新优选。")
            }

            var next = previous.selecting(target, automatic: request.automatic, requestID: request.id, settings: nextPreferences)
            let indexStamp = SplitRuleLogStore.shared.compiledModDate()
            // A node-only switch is pinned to the live mapping even if another process has published a new file.
            let policy: ProviderRoutingPolicy
            if let routing = request.routing {
                if routing.preferences.mode == .split && routing.revision != activePolicy.revision {
                    policy = try ProviderRoutingPolicy.load(mode: .split, verifyDigest: false)
                } else {
                    policy = try policyForUpdate(routing.preferences, indexStamp: indexStamp)
                }
                try policy.validate(requestedRevision: routing.revision)
            } else { policy = activePolicy }
            next.routingRevision = policy.revision
            commit(next, policy: policy, targetAccount: account) { [weak self] result in
                guard let self else {
                    completion(.failure(WARPError.message("隧道已释放。")))
                    return
                }
                switch result {
                case .success:
                    self.runningCache = cache
                    if request.routing != nil { self.lastCompiledModDate = indexStamp }
                    let now = ProcessInfo.processInfo.systemUptime
                    self.watchdogFailedEndpoints.clear(target.id)
                    let syncedFailed = request.failedEndpointIDs?.filter { $0 != target.id } ?? []
                    if !syncedFailed.isEmpty {
                        self.watchdogFailedEndpoints.markFailed(syncedFailed, now: now, excluding: target.id)
                    }
                    let failedSuffix = syncedFailed.isEmpty ? "" : " syncedFailed=\(syncedFailed.count)"
                    Diagnostics.record("hot switch session=\(next.sessionID) revision=\(next.revision) endpoint=\(target.id) engine=rust-v4\(failedSuffix)", process: "tunnel")
                    completion(.success(next))
                case .failure(let error):
                    completion(.failure(error))
                }
            }
        } catch {
            completion(.failure(error))
        }
    }

    // Coordinator is confined to the provider serial queue; packetFlow batches are independently
    // gated while NE and the data plane change. Keep the actual installed NE object and runtime
    // for rollback: rebuilding old rules from disk could accidentally install a newer generation.
    private func commit(_ next: ActiveTunnelState, policy: ProviderRoutingPolicy, targetAccount: WARPAccount? = nil, completion: @escaping (Result<Void, Error>) -> Void) {
        do {
            guard !settingsOutcomeUnknown, !isApplyingSettingsOrSwitching, let previous = runtimeState, let nativeL3,
                  let previousSettings = installedSettings else {
                throw WARPError.message("隧道尚未就绪。")
            }
            let changeEndpoint = previous.endpoint != next.endpoint
            let changePolicy = previous.routingRevision != next.routingRevision
                || previous.settings.routing != next.settings.routing
                || previous.settings.privacyMode != next.settings.privacyMode
                || previous.settings.customDNS != next.settings.customDNS
                || previous.settings.doNotSetDNS != next.settings.doNotSetDNS
            if changeEndpoint || changePolicy {
                guard let oldAccount = activeAccount else { throw WARPError.message("隧道身份不可用。") }
                let account = changeEndpoint ? (targetAccount ?? oldAccount) : oldAccount
                let isCellularCommit = lastPathExpensive ?? (defaultPath?.isExpensive ?? false)
                let mtu = next.settings.effectiveMTU(for: next.settings.addressFamily, isWiFi: !isCellularCommit)
                nativeL3.configureMTU(mtu)
                let learned = nativeL3.directRouteIPs()
                let targetPlan = try TunnelNetworkSettings.makeNativeL3Plan(endpoint: next.endpoint, account: account, mtu: mtu,
                    preferences: next.settings, policy: policy, dynamicDirectIPv4s: learned, useL4FakeIP: true)
                let target = targetPlan.settings
                let union: NEPacketTunnelNetworkSettings? = changeEndpoint
                    ? try TunnelNetworkSettings.makeNativeL3(endpoint: previous.endpoint, account: account, mtu: mtu,
                        preferences: next.settings, policy: policy, additionalEndpoints: [next.endpoint], dynamicDirectIPv4s: learned, useL4FakeIP: true) : nil
                let previousPolicy = activePolicy
                isApplyingSettingsOrSwitching = true
                nativeL3.setPolicyTransition(true)
                let tx = TunnelSwitchTransaction(
                    installUnionRoutes: {},
                    closeConnections: {},
                    reloadTarget: {
                        if changeEndpoint { try nativeL3.switchEndpoint(to: next.endpoint, account: account) }
                        if changePolicy {
                            nativeL3.configurePrivacy(preferences: next.settings)
                            nativeL3.installPolicy(policy, preferences: next.settings)
                        }
                    },
                    installTargetRoutes: {},
                    saveTarget: { try self.runtimeStore.save(next) },
                    reloadPrevious: {
                        if changePolicy {
                            nativeL3.configurePrivacy(preferences: previous.settings)
                            nativeL3.installPolicy(previousPolicy, preferences: previous.settings)
                        }
                        if changeEndpoint { try nativeL3.switchEndpoint(to: previous.endpoint, account: oldAccount) }
                    },
                    installPreviousRoutes: {},
                    savePrevious: { try self.runtimeStore.save(previous) }
                )
                tx.performAsync(
                    installUnionRoutesAsync: { [weak self] cb in
                        guard let self, let union else { cb(nil); return }
                        self.applyNetworkSettings(union) { res in
                            cb(res.err)
                        }
                    },
                    installTargetRoutesAsync: { [weak self] cb in
                        guard let self else { cb(WARPError.message("隧道已释放。")); return }
                        self.applyNetworkSettings(target) { res in
                            cb(res.err)
                        }
                    },
                    installPreviousRoutesAsync: { [weak self] cb in
                        guard let self else { cb(WARPError.message("隧道已释放。")); return }
                        self.applyNetworkSettings(previousSettings) { res in
                            cb(res.err)
                        }
                    },
                    completion: { [weak self] error in
                        guard let self else {
                            completion(.failure(error ?? WARPError.message("隧道已释放。")))
                            return
                        }
                        self.isApplyingSettingsOrSwitching = false
                        if let error {
                            if (error as? TunnelSwitchFailure)?.restored != false {
                                nativeL3.setPolicyTransition(false)
                            } else {
                                self.settingsOutcomeUnknown = true
                                self.cancelTunnelOnce(error)
                            }
                            completion(.failure(error))
                            return
                        }
                        if changePolicy {
                            self.lastFlushedLogVersion = 0
                            SplitRuleLogStore.shared.saveSnapshot(.empty)
                        }
                        nativeL3.setPolicyTransition(false)
                        if changeEndpoint {
                            let h = nativeL3.healthSnapshot()
                            self.watchdogLastTxPackets = h.txPackets
                            self.watchdogLastRxPackets = h.rxPackets
                            self.watchdogStallSinceUptime = nil
                        }
                        self.lastDirectRouteVersion = nativeL3.directRouteVersion()
                        self.lastDirectRouteRefreshUptime = ProcessInfo.processInfo.systemUptime
                        self.activeAccount = account
                        self.installedSettings = target
                        self.activeRouteMode = targetPlan.mode
                        self.activeIncludedRoutes = targetPlan.includedCount
                        self.activeExcludedRoutes = targetPlan.excludedCount
                        self.appliedMTU = mtu
                        self.selected = next.endpoint
                        self.preferences = next.settings
                        self.activePolicy = policy
                        self.runtimeState = next
                        completion(.success(()))
                    }
                )
                return
            } else {
                try runtimeStore.save(next)
                selected = next.endpoint
                preferences = next.settings
                activePolicy = policy
                runtimeState = next
                completion(.success(()))
            }
        } catch {
            completion(.failure(error))
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        queue.async { [self] in
            isSleeping = true
            pathDebounceItem?.cancel()
            pathDebounceItem = nil
            trafficFlushTimer?.cancel()
            trafficFlushTimer = nil
            maintenanceTimer?.cancel()
            maintenanceTimer = nil
            _ = currentTrafficStats(persist: true)
            if let nativeL3, nativeL3.routingLogVersion() != lastFlushedLogVersion {
                SplitRuleLogStore.shared.saveSnapshot(nativeL3.routingLogSnapshot())
                lastFlushedLogVersion = nativeL3.routingLogVersion()
            }
            nativeL3?.enterSleep()
            completionHandler()
        }
    }
    override func wake() {
        Diagnostics.record("device wake", process: "tunnel")
        queue.async { [self] in
            isSleeping = false
            watchdogStallSinceUptime = nil
            nativeL3?.exitSleepAndWake(reason: "wake", isExpensive: defaultPath?.isExpensive)
            startTrafficFlushTimer()
            startMaintenanceTimer(intervalMs: 2_000)
        }
    }
}

private final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T
    init(_ value: T) { self.value = value }
    func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
    func set(_ newValue: T) { lock.lock(); value = newValue; lock.unlock() }
}

private extension Result where Success == Void {
    var err: Failure? {
        if case .failure(let error) = self { return error }
        return nil
    }
}

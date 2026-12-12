import Foundation
import Network
import NetworkExtension
import Observation
import SwiftUI
import UIKit

extension VPNModel {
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

    /// Returns the pure cold-start probe median when available so disconnected re-optimization
    /// compares apples-to-apples instead of against a previously connected Keep-Alive RTT.
    func probedLatency(for endpoint: WARPEndpoint) -> Int? {
        if let med = results[endpoint.id]?.median.map(Int.init), med > 0 { return med }
        return measurements[endpoint.id]?.latencyMS
    }

    func syncConnectionLatency() {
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
    func preferredNode(in cache: NodeCache) -> WARPEndpoint? {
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
        guard settings.accountMode != .personal else { return }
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
        if !endpoints.isEmpty { return canTestCachedNodes }
        return canOptimize
    }

    /// Node-picker speed test:
    /// - When cached nodes exist: tests all cached nodes directly (hot-tests via physical UDP when connected and switches if a non-retried node has strictly lower latency; probes cached nodes when disconnected and updates selection if automatic).
    /// - When no cached nodes exist yet: triggers full node optimization.
    func refreshFromNodePicker() {
        guard canRefreshFromNodePicker else { return }
        nodeSwitchError = nil
        nodeRefreshNotice = nil
        if !endpoints.isEmpty, canTestCachedNodes {
            testCachedNodes(switchIfLower: connected)
            return
        }
        startPreparation(force: true, allowOptimization: true, allowWhileConnected: connected)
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
            var udpMatchesByID: [String: FastHandshakeScreener.Match] = [:]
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
                    udpMatchesByID = Dictionary(uniqueKeysWithValues: matches.map { ($0.endpoint.id, $0) })
                    for ep in allNodes {
                        try await self.recordLatency(endpoint: ep, delay: udpMatchesByID[ep.id]?.rttMS ?? -1, location: nil, cache: cached)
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
            if let liveSession, runtimeState?.sessionID == liveSession, systemConnected, !stoppingConnection {
                var didSwitch = false
                if switchIfLower {
                    // Compare same-protocol UDP handshake RTTs and exclude retried nodes to avoid false low RTTs.
                    let baselineUDP: Int? = {
                        if let m = udpMatchesByID[original.endpoint.id], m.rttMS > 0 { return m.rttMS }
                        return nil
                    }()
                    let bestCandidate: (endpoint: WARPEndpoint, delay: Int)? = cached.results.compactMap { res in
                        guard let match = udpMatchesByID[res.endpoint.id], !match.retried, match.rttMS > 0 else { return nil }
                        return (res.endpoint, match.rttMS)
                    }.min(by: { $0.delay < $1.delay })

                    if let best = bestCandidate,
                       best.endpoint != original.endpoint,
                       baselineUDP.map({ best.delay < $0 }) ?? true {
                        do {
                            let state = try await self.hotSwitch(to: best.endpoint, automatic: original.automatic, measurementCache: cached)
                            self.acceptRuntime(state, preservingVerification: false)
                            let trace = try await self.verifyCurrentTunnel()
                            self.markConnected(trace)
                            self.syncConnectionLatency()
                            if !original.automatic {
                                self.storeChoice(endpoint: best.endpoint, automatic: false)
                            }
                            didSwitch = true
                            let notice = baselineUDP.map { "已无感切换更低延迟节点 · \(best.delay) ms（原 \($0) ms）" }
                                ?? "已无感切换更低延迟节点 · \(best.delay) ms"
                            self.nodeRefreshNotice = notice
                            self.message = LocalizedText(notice)
                        } catch {
                            // Never tear down a working VPN just because an opportunistic switch failed.
                            self.nodeRefreshNotice = "测速已完成（VPN 保持原节点连接）"
                            self.message = "测速已完成（VPN 保持原节点连接）"
                        }
                    } else {
                        let notice = baselineUDP.map { "当前节点已是最低延迟，保持不变（\($0) ms）" }
                            ?? "当前节点已是最低延迟，保持不变"
                        self.nodeRefreshNotice = notice
                        self.message = LocalizedText(notice)
                    }
                }
                if !didSwitch, !Task.isCancelled, runtimeState?.sessionID == liveSession, systemConnected, !stoppingConnection {
                    if let trace = try? await self.verifyCurrentTunnel() {
                        self.connectionLocation = trace.location
                        if let loc = trace.location { self.nodeLocations[self.selected.id] = loc }
                        self.connectionLatency = trace.milliseconds
                        self.syncConnectionLatency()
                    }
                }
            } else if !active {
                if original.automatic, let first = preferredNode(in: cached) {
                    selected = first
                    if first != original.endpoint, let bestMS = self.measurements[first.id]?.latencyMS, bestMS > 0 {
                        let notice = "已切换更低延迟节点 · \(bestMS) ms"
                        self.nodeRefreshNotice = notice
                        self.message = LocalizedText(notice)
                    } else if let curMS = self.measurements[first.id]?.latencyMS, curMS > 0 {
                        let notice = "测速完成 · 当前最优 \(curMS) ms"
                        self.nodeRefreshNotice = notice
                        self.message = LocalizedText(notice)
                    } else {
                        self.nodeRefreshNotice = "延迟测试完成"
                    }
                } else {
                    self.nodeRefreshNotice = "延迟测试完成"
                }
            }
        }
    }

    func showLatencyWave(_ endpoints: [WARPEndpoint]) {
        testingNodeIDs = Set(endpoints.map(\.id))
        message = "延迟测试"
    }
    func recordLatency(endpoint: WARPEndpoint, delay: Int, location: ConnectionLocation? = nil, cache: NodeCache) throws {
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

    func startPreparation(force requestedForce: Bool = false, allowOptimization: Bool = true, allowWhileConnected: Bool = false) {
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
        if !force {
            do {
                if let account = try accounts.load(kind), let saved = try caches.load(for: configuration),
                   saved.isValid(for: account, now: Date(), family: family, settings: configuration) {
                    preparationTask?.cancel(); generation = UUID()
                    cache = saved; apply(saved)
                    scanning = false; resumablePreparation = false
                    progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: "节点缓存有效")
                    message = "节点缓存有效"
                    try? checkpoints.remove(for: configuration)
                    return
                }
            } catch { fail(error); return }
        }
        guard allowOptimization else { return }
        if connected && isIncludeAllNetworksActive {
            message = "全局强力锁网模式下请先断开 VPN 再重新优选"
            return
        }
        if (force && !connected) || cache?.kind != kind || cache?.addressFamily != family {
            if !connected { cache = nil; results = [:]; endpoints = [] }
        }
        settingsDebounceTask?.cancel()
        settingsDebounceTask = nil
        secondaryProtocolTask?.cancel()
        secondaryProtocolTask = nil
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
            if !connected, let mgr = manager, mgr.isOnDemandEnabled {
                mgr.isOnDemandEnabled = false
                mgr.onDemandRules = nil
                try? await mgr.saveToPreferences()
            }
            do {
                let activeCheckpoints: OptimizationCheckpointStore? = connected ? nil : checkpoints
                let preparation = NodePreparation(accounts: accounts, caches: caches,
                    registration: WARPRegistration(), optimizer: MihomoOptimizer(family: family, settings: configuration, checkpoints: activeCheckpoints ?? OptimizationCheckpointStore(root: FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-ephemeral-checkpoints")), userInitiated: force, bindInterface: connected ? currentPhysicalInterface : nil),
                    family: family, settings: configuration, checkpoints: activeCheckpoints)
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
                    pendingAutoConnect = nil
                    message = "已暂停，已完成的探测已保存；回来后会继续优选"
                    progress = progress.stopped(failed: false, detail: message)
                }
                else if error is EndpointProbe.BudgetReached {
                    pendingAutoConnect = nil
                    message = "本轮优选时间已到，已保存进度，可继续优选。"
                    progress = progress.stopped(failed: false, detail: message)
                } else if settings.protocolPreference == .auto, let fallback = nextAutoProtocol(after: kind) {
                    autoProtocolAttempted.insert(kind)
                    Diagnostics.record("auto protocol fallback \(kind.rawValue) -> \(fallback.rawValue)", process: "app")
                    var updated = settings
                    updated.tunnelProtocol = fallback
                    if (try? applySettings(updated)) != nil, generation != ticket { return }
                    pendingAutoConnect = nil
                    fail(error)
                } else {
                    pendingAutoConnect = nil
                    fail(error)
                }
                resumablePreparation = (try? pendingCheckpoint(kind: kind, settings: configuration)) != nil
            }
            guard generation == ticket else { return }
            scanning = false
            endBackgroundExecution()
            if errorMessage == nil && cacheIsFresh {
                await connectAfterOptimizationIfReady()
            } else {
                pendingAutoConnect = nil
            }
        }
    }

    func receive(_ update: PreparationUpdate, ticket: UUID, kind: WARPProtocol) {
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
                if !connected, automaticSelection, let best = endpoints.first { selected = best }
            }
        }
    }

    func startDualProtocolPreparation(force: Bool, allowOptimization: Bool) {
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
                !hasValidCache(for: kind, family: family, settings: configuration)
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
                    }
                if !connected, selected.kind != winner { selected = WARPEndpoint.placeholder(for: settings) }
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
        if connected && isIncludeAllNetworksActive {
            message = "全局强力锁网模式下请先断开 VPN 再重新优选"
            return
        }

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
                        }
                if selected.kind != readyKind { selected = WARPEndpoint.placeholder(for: settings) }
                cache = saved; apply(saved)
                preloadedKind = readyKind
            }
        } else if force && !connected {
            cache = nil; results = [:]; endpoints = []
        }

        settingsDebounceTask?.cancel()
        settingsDebounceTask = nil
        secondaryProtocolTask?.cancel()
        secondaryProtocolTask = nil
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
            if !connected, let mgr = manager, mgr.isOnDemandEnabled {
                mgr.isOnDemandEnabled = false
                mgr.onDemandRules = nil
                try? await mgr.saveToPreferences()
            }

            var failedProtocols: [WARPProtocol] = []
            var lastError: Error?
            var cancelledOrBudget = false
            var deferredSecondaryProtocol: WARPProtocol?

            for (idx, stepKind) in protocolsToPrepare.enumerated() {
                if Task.isCancelled || generation != ticket { cancelledOrBudget = true; break }
                let stepConfig = configuration.forProtocol(stepKind).connectionSettings
                do {
                    let activeCheckpoints: OptimizationCheckpointStore? = connected ? nil : checkpoints
                    let preparation = NodePreparation(
                        accounts: accounts,
                        caches: caches,
                        registration: WARPRegistration(),
                        optimizer: MihomoOptimizer(family: family, settings: stepConfig, checkpoints: activeCheckpoints ?? OptimizationCheckpointStore(root: FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-ephemeral-checkpoints")), userInitiated: force, bindInterface: connected ? currentPhysicalInterface : nil),
                        family: family,
                        settings: stepConfig,
                        checkpoints: activeCheckpoints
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
                    // Primary-First: once the first protocol succeeds in a 2-step dual-auto run,
                    // finish immediately so the user can connect without waiting for the second protocol,
                    // and defer the second protocol to a silent low-priority background task.
                    if idx == 0 && protocolsToPrepare.count == 2 {
                        deferredSecondaryProtocol = protocolsToPrepare[1]
                        break
                    }
                } catch {
                    guard generation == ticket else { cancelledOrBudget = true; break }
                    if Task.isCancelled || error is CancellationError {
                        message = "已暂停，已完成的探测已保存；回来后会继续优选"
                        progress = progress.stopped(failed: false, detail: message)
                        cancelledOrBudget = true
                        break
                    }
                    if error is EndpointProbe.BudgetReached {
                        if idx < protocolsToPrepare.count - 1 {
                            failedProtocols.append(stepKind)
                            lastError = error
                            Diagnostics.record("dual-auto protocol=\(stepKind.rawValue) budget reached; failing over to next protocol", process: "app")
                            continue
                        }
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
                pendingAutoConnect = nil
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
                pendingAutoConnect = nil
                let fallbackMsg: LocalizedText = family == .ipv6
                    ? "AWG 与 WG 在 IPv6 下均未找到可用节点，当前网络可能不支持 IPv6 或节点不可达，请切回 IPv4 或更换网络后重试。"
                    : "AWG 与 WG 均未找到可用节点，请检查网络后重试。"
                fail(family == .ipv6 ? WARPError.message(fallbackMsg) : (lastError ?? WARPError.message(fallbackMsg)))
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
            if errorMessage == nil && cacheIsFresh {
                await connectAfterOptimizationIfReady()
            } else {
                pendingAutoConnect = nil
            }
            if let secondary = deferredSecondaryProtocol,
               !connected,
               !busy,
               generation == ticket,
               addressFamily == family,
               settings.protocolPreference == .auto {
                scheduleSilentSecondaryPreparation(
                    kind: secondary,
                    family: family,
                    configuration: configuration,
                    force: force,
                    ticket: ticket
                )
            }
        }
    }

    func receiveDualUpdate(_ update: PreparationUpdate, ticket: UUID, kind: WARPProtocol, stepIndex: Int, totalSteps: Int) {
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
            // Keep live node list stable while VPN is connected until the new cache commits.
            guard !connected else { return }
            // Keep Fast-First unlock for the first protocol when no cache is loaded yet,
            // without wiping an already-ready sibling cache during step 2 / single-sided supplement.
            guard cache == nil || cache?.kind == kind else { return }
            if settings.tunnelProtocol != kind {
                settings.tunnelProtocol = kind
                try? settings.save(root: offlineSettingsRoot)
            }
            if selected.kind != kind { selected = WARPEndpoint.placeholder(for: settings) }
            results[result.endpoint.id] = result
            let cap = effectiveSettings.strength.cacheSize
            let ranked = Array(results.values.filter { $0.endpoint.kind == kind }.sorted(by: ProbeResult.isBetter).prefix(cap))
            endpoints = ranked.map(\.endpoint)
            if let account = try? accounts.load(kind),
               let interim = try? NodeCache(account: account, results: ranked, now: Date(), family: addressFamily, settings: effectiveSettings.forProtocol(kind)) {
                cache = interim
                if automaticSelection, let best = endpoints.first { selected = best }
            }
        }
    }

    private func scheduleSilentSecondaryPreparation(
        kind: WARPProtocol,
        family: IPAddressFamily,
        configuration: UserSettings,
        force: Bool,
        ticket: UUID
    ) {
        secondaryProtocolTask?.cancel()
        secondaryProtocolTask = Task(priority: .utility) { [weak self] in
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            guard let self,
                  !Task.isCancelled,
                  self.generation == ticket,
                  !self.connected,
                  !self.busy,
                  !self.scanning,
                  self.addressFamily == family,
                  self.settings.protocolPreference == .auto else { return }

            let stepConfig = configuration.forProtocol(kind).connectionSettings
            let preparation = NodePreparation(
                accounts: self.accounts,
                caches: self.caches,
                registration: WARPRegistration(),
                optimizer: MihomoOptimizer(family: family, settings: stepConfig, checkpoints: self.checkpoints, userInitiated: false),
                family: family,
                settings: stepConfig,
                checkpoints: self.checkpoints
            )
            do {
                let ready = try await preparation.prepare(kind: kind, force: force) { _ in }
                guard !Task.isCancelled,
                      self.generation == ticket,
                      !self.connected,
                      !self.busy,
                      !self.scanning,
                      self.addressFamily == family,
                      self.settings.protocolPreference == .auto else { return }

                let winner = self.bestCachedProtocol(family: family)
                Diagnostics.record("dual-auto silent-secondary protocol=\(kind.rawValue) cache=\(ready.reusedCache ? "hit" : "saved") winner=\(winner.rawValue)", process: "app")
                if winner == kind, self.automaticSelection {
                    if self.settings.tunnelProtocol != winner {
                        self.settings.tunnelProtocol = winner
                        try? self.settings.save(root: self.offlineSettingsRoot)
                        }
                    if self.selected.kind != winner { self.selected = WARPEndpoint.placeholder(for: self.settings) }
                    self.cache = ready.cache
                    self.apply(ready.cache)
                }
                let summary = self.dualComparisonSummary(winner: winner, family: family, failed: [])
                self.message = summary
                self.progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: summary)
            } catch {
                if !(Task.isCancelled || error is CancellationError) {
                    Diagnostics.record("dual-auto silent-secondary protocol=\(kind.rawValue) skipped: \(error.localizedDescription)", process: "app")
                }
            }
        }
    }

    func dualComparisonSummary(winner: WARPProtocol, family: IPAddressFamily, failed: [WARPProtocol]) -> LocalizedText {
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

    func applyRefreshBenchmarkIfNeeded(family: IPAddressFamily, configuration: UserSettings) {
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

    func pendingCheckpoint(kind: WARPProtocol, settings: UserSettings) throws -> OptimizationCheckpoint? {
        try Self.pendingCheckpoint(kind: kind, settings: settings, accounts: accounts, caches: caches, checkpoints: checkpoints)
    }

    nonisolated static func pendingCheckpoint(kind: WARPProtocol, settings: UserSettings, accounts: KeychainAccountStore,
                                                      caches: NodeCacheStore, checkpoints: OptimizationCheckpointStore) throws -> OptimizationCheckpoint? {
        guard let account = try accounts.load(kind), let saved = try checkpoints.load(for: settings),
              saved.isValid(account: account, settings: settings, now: Date()) else { return nil }
        if let cached = try caches.load(for: settings),
           cached.isValid(for: account, now: Date(), family: settings.addressFamily, settings: settings),
           cached.createdAt >= saved.startedAt || settings.cacheNeverExpires && saved.userInitiated != true { return nil }
        return saved
    }

    func apply(_ cache: NodeCache) {
        guard cache.kind == selected.kind, cache.addressFamily == addressFamily else { return }
        results = Dictionary(cache.results.map { ($0.endpoint.id, $0) }, uniquingKeysWith: { _, new in new })
        endpoints = cache.results.map(\.endpoint)
        measurements = NodeMeasurementStore().load(for: cache)
        let stored = AppGroupPreferences.shared.string(forKey: choiceKey)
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

    var cacheExpiryShortText: String {
        cacheExpiryShortText(at: Date())
    }

    func cacheExpiryShortText(at now: Date) -> String {
        guard let cache else { return scanning ? "优选中…" : "待优选" }
        let policy = cacheValidationSettings
        if policy.cacheNeverExpires { return "永不过期" }
        let remaining = cache.expiry(settings: policy).timeIntervalSince(now)
        if remaining <= 0 { return "已过期" }
        let totalHours = Int(remaining) / 3600
        let days = totalHours / 24
        let hours = totalHours % 24
        if days >= 1 {
            return "剩余 \(days)天 \(hours)小时"
        }
        if hours >= 1 {
            return "剩余 \(hours)小时"
        }
        return "剩余不足 1小时"
    }

    func cacheRemainingRatio(at now: Date) -> Double {
        guard let cache else { return 0 }
        let policy = cacheValidationSettings
        if policy.cacheNeverExpires { return 1 }
        let lifetime = policy.cacheLifetime
        guard lifetime.isFinite, lifetime > 0 else { return 1 }
        let remaining = cache.expiry(settings: policy).timeIntervalSince(now)
        return max(0, min(1, remaining / lifetime))
    }

    func isCacheExpiringSoon(at now: Date) -> Bool {
        guard let cache else { return false }
        let policy = cacheValidationSettings
        if policy.cacheNeverExpires { return false }
        let remaining = cache.expiry(settings: policy).timeIntervalSince(now)
        return remaining > 0 && remaining < 86_400
    }

    func refreshFromHomeCard() {
        guard canOptimize, !scanning else { return }
        autoProtocolAttempted.removeAll()
        errorMessage = nil
        startPreparation(force: true, allowOptimization: true, allowWhileConnected: connected)
    }

    func hasValidCache(for kind: WARPProtocol, family: IPAddressFamily, settings: UserSettings) -> Bool {
        let config = settings.forProtocol(kind).connectionSettings
        guard let account = try? accounts.load(kind),
              let saved = try? caches.load(for: config) else { return false }
        return saved.isValid(for: account, now: Date(), family: family, settings: config)
    }

    func lowestLatency(for kind: WARPProtocol, family: IPAddressFamily) -> Int? {
        guard let cached = try? caches.load(kind, family: family),
              !cached.results.isEmpty else { return nil }
        let savedMeasurements = NodeMeasurementStore().load(for: cached)
        return cached.results.compactMap { result -> Int? in
            if let live = savedMeasurements[result.endpoint.id]?.latencyMS, live > 0 { return live }
            if let med = result.median, med > 0 { return Int(med) }
            return nil
        }.min()
    }

    /// Compares both AWG and WG caches and picks the faster healthy protocol.
    /// Avoids locking Auto mode onto a crippled 1-2 node cache when the sibling protocol has >= 3 nodes.
    func bestCachedProtocol(family: IPAddressFamily? = nil) -> WARPProtocol {
        let targetFamily = family ?? settings.addressFamily
        let awgCount = (try? caches.load(.awg, family: targetFamily))?.results.count ?? 0
        let wgCount = (try? caches.load(.wg, family: targetFamily))?.results.count ?? 0
        let awgLatency = lowestLatency(for: .awg, family: targetFamily)
        let wgLatency = lowestLatency(for: .wg, family: targetFamily)
        switch (awgLatency, wgLatency) {
        case let (a?, w?):
            let awgComplete = awgCount >= 3
            let wgComplete = wgCount >= 3
            if awgComplete != wgComplete {
                return awgComplete ? .awg : .wg
            }
            return w < a ? .wg : .awg
        case (.some, nil):
            return .awg
        case (nil, .some):
            return .wg
        case (nil, nil):
            return .awg
        }
    }

}

import Foundation
import Network
import NetworkExtension
import Observation
import SwiftUI
import UIKit

extension VPNModel {
    func chooseAutomatic() {
        guard !nodeSwitchingUnavailable, let cache, let first = preferredNode(in: cache) else { return }
        nodeSwitchError = nil
        if scanning { preparationTask?.cancel(); scanning = false }
        if connected { beginNodeSwitch(to: first, automatic: true); return }
        automaticSelection = true; AppGroupPreferences.shared.set("auto", forKey: choiceKey)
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
        AppGroupPreferences.shared.set(endpoint.id, forKey: choiceKey)
    }

    func beginNodeSwitch(to endpoint: WARPEndpoint, automatic: Bool) {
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
        switchingTask = Task { [weak self] in
            guard let self else { return }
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

    var isRunningGLaDOS: Bool {
        if let running = runningSettings {
            return running.protocolPreference == .glados
        }
        if let state = runtimeState {
            return state.settings.protocolPreference == .glados
        }
        return settings.protocolPreference == .glados
    }

    var runningGLaDOSDisplayName: String? {
        if let name = runtimeState?.gladosNodeName, !name.isEmpty { return name }
        return activeGLaDOSNode?.localizedDisplayName
    }

    var runningProtocolBadgeLabel: String {
        isRunningGLaDOS ? "AnyTLS" : (runtimeState?.endpoint.kind.label ?? selected.kind.label)
    }

    func beginGLaDOSSwitch(to node: AnyTLSNode, previousSettings: UserSettings) {
        guard !switching else { return }
        switching = true
        invalidateVerification()
        message = "正在切换至 AnyTLS 节点 (\(node.localizedDisplayName))"
        switchingTask = Task { [weak self] in
            guard let self else { return }
            do {
                try await DisconnectedPreparation.run(
                    disconnect: { await self.stopTunnelDisablingOnDemand() },
                    waitUntilDisconnected: { try await self.waitUntilDisconnected() },
                    prepare: { }
                )
                try Task.checkCancellation()
                try await self.startGLaDOSTunnel(to: node)
                try await self.waitForTunnel()
                for _ in 0..<20 {
                    self.refreshStatus()
                    if self.runtimeState != nil { break }
                    try? await Task.sleep(nanoseconds: 150_000_000)
                }
                let trace = try await self.verifyCurrentTunnel(minimumTimeout: 6, allowFallback: false)
                self.markConnected(trace)
                self.progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: "已切换至 AnyTLS 专线")
                self.message = "已切换至 \(node.localizedDisplayName)"
            } catch {
                if !Task.isCancelled {
                    if self.systemConnected { self.stopUnverifiedConnection() }
                    self.fail(error)
                }
            }
            self.switching = false
            self.switchingTask = nil
            self.endBackgroundExecution()
            self.refreshStatus()
        }
    }

    func beginWARPSwitchFromGLaDOS(previousSettings: UserSettings) {
        guard !switching else { return }
        switching = true
        invalidateVerification()
        message = "正在断开 AnyTLS 并切换至 \(settings.tunnelProtocol.label)"
        switchingTask = Task { [weak self] in
            guard let self else { return }
            do {
                try await DisconnectedPreparation.run(
                    disconnect: { await self.stopTunnelDisablingOnDemand() },
                    waitUntilDisconnected: { try await self.waitUntilDisconnected() },
                    prepare: { }
                )
                try Task.checkCancellation()
                self.switching = false
                self.switchingTask = nil
                if self.cacheIsFresh, self.cache != nil {
                    await self.connect()
                } else {
                    self.startPreparation(allowOptimization: true)
                }
                return
            } catch {
                if !Task.isCancelled { self.fail(error) }
            }
            self.switching = false
            self.switchingTask = nil
            self.endBackgroundExecution()
            self.refreshStatus()
        }
    }

    func beginProtocolSwitch(to kind: WARPProtocol, previousSettings: UserSettings) {
        guard !switching else { return }
        let running = effectiveSettings
        let previousRuntime = runtimeState
        switching = true; invalidateVerification(); message = "正在检查 \(kind.label) 本地缓存"
        switchingTask = Task { [weak self] in
            guard let self else { return }
            var disconnectingForPreparation = false
            do {
                if let cached = try CachedTunnelTarget.load(kind: kind, running: running, latest: settings, accounts: accounts, caches: caches),
                   let choice = CachedNodeChoice.resolve(cached, stored: AppGroupPreferences.shared.string(forKey: nodeChoiceKey(kind,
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
                    try await DisconnectedPreparation.run(disconnect: { await self.stopTunnelDisablingOnDemand() },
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
                    do {
                        try previousSettings.save(); settings = previousSettings
                    } catch { Diagnostics.record("switch preference rollback failed: \(error.localizedDescription)", process: "app") }
                    if systemConnected, let prev = previousRuntime {
                        if runtimeState?.endpoint != prev.endpoint || runtimeState?.automatic != prev.automatic {
                            do {
                                acceptRuntime(try await hotSwitch(to: prev.endpoint, automatic: prev.automatic))
                                let restoredTrace = try await verifyCurrentTunnel(minimumTimeout: 4, allowFallback: false)
                                markConnected(restoredTrace)
                            } catch {
                                if !systemConnected { stopUnverifiedConnection() }
                            }
                        } else if verifiedRuntime == nil, let restoredTrace = try? await verifyCurrentTunnel(minimumTimeout: 4, allowFallback: false) {
                            markConnected(restoredTrace)
                        }
                    } else if !systemConnected {
                        stopUnverifiedConnection()
                    }
                }
                fail(error)
            }
            switching = false; switchingTask = nil
            endBackgroundExecution()
            refreshStatus()
        }
    }

    func recordAppFailedEndpoint(_ endpointID: String, now: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        appFailedEndpoints = appFailedEndpoints.filter { now - $0.value < WatchdogFailedEndpointTable.defaultTTL }
        appFailedEndpoints[endpointID] = now
    }

    func clearAppFailedEndpoint(_ endpointID: String) {
        appFailedEndpoints.removeValue(forKey: endpointID)
    }

    func collectFailedEndpointIDs(excluding targetID: String, extra: [String] = [],
                                  now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> [String] {
        appFailedEndpoints = appFailedEndpoints.filter { now - $0.value < WatchdogFailedEndpointTable.defaultTTL }
        var seen: Set<String> = [targetID]
        var result: [String] = []
        func appendIfNew(_ id: String) {
            guard !id.isEmpty, seen.insert(id).inserted else { return }
            result.append(id)
        }
        for id in extra { appendIfNew(id) }
        for (id, _) in appFailedEndpoints { appendIfNew(id) }
        for (id, measurement) in measurements where (measurement.latencyMS ?? 0) < 0 {
            appendIfNew(id)
        }
        return Array(result.prefix(64))
    }

    func hotSwitch(to endpoint: WARPEndpoint, automatic: Bool, measurementCache: NodeCache? = nil,
        routing: TunnelSwitchRequest.RoutingUpdate? = nil, failedEndpointIDs: [String] = []) async throws -> ActiveTunnelState {
        var acquiredLock = false
        if hotSwitchInFlight {
            let waiterID = UUID()
            await withTaskCancellationHandler {
                await withCheckedContinuation { cont in
                    hotSwitchWaiters.append((id: waiterID, continuation: cont))
                }
            } onCancel: {
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    if let idx = self.hotSwitchWaiters.firstIndex(where: { $0.id == waiterID }) {
                        let cancelled = self.hotSwitchWaiters.remove(at: idx)
                        cancelled.continuation.resume()
                    }
                }
            }
            if Task.isCancelled {
                if let idx = hotSwitchWaiters.firstIndex(where: { $0.id == waiterID }) {
                    hotSwitchWaiters.remove(at: idx)
                }
                throw CancellationError()
            }
            acquiredLock = true
        } else {
            hotSwitchInFlight = true
            acquiredLock = true
        }
        defer {
            if acquiredLock {
                if !hotSwitchWaiters.isEmpty {
                    let next = hotSwitchWaiters.removeFirst()
                    next.continuation.resume()
                } else {
                    hotSwitchInFlight = false
                }
            }
        }
        try Task.checkCancellation()
        guard systemConnected, let session = manager?.connection as? NETunnelProviderSession,
              let current = runtimeState else { throw WARPError.message("当前隧道不支持热切换，请重新连接一次。") }
        let syncedFailed = collectFailedEndpointIDs(excluding: endpoint.id, extra: failedEndpointIDs)
        let request = TunnelSwitchRequest(id: UUID(), sessionID: current.sessionID, expectedRevision: current.revision,
            endpoint: endpoint, automatic: automatic, measurementCacheCreatedAt: measurementCache?.createdAt,
            routing: routing, failedEndpointIDs: syncedFailed.isEmpty ? nil : syncedFailed)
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
                let sameLiveTunnel = runtimeState?.sessionID == state.sessionID && runtimeState?.endpoint.id == state.endpoint.id
                acceptRuntime(state, preservingVerification: sameLiveTunnel)
            } else if let state = try? ActiveTunnelStore().load(), state.sessionID == request.sessionID, systemConnected {
                if request.isConfirmed(by: state), [.connected, .reasserting].contains(session.status) { return state }
                let sameLiveTunnel = runtimeState?.sessionID == state.sessionID && runtimeState?.endpoint.id == state.endpoint.id
                acceptRuntime(state, preservingVerification: sameLiveTunnel)
            } else if routing == nil, !systemConnected, manager?.isOnDemandEnabled != true {
                stopUnverifiedConnection(disableOnDemand: false)
            }
            throw error
        }
    }

    func queryRuntime(_ session: NETunnelProviderSession) async throws -> ActiveTunnelState {
        let data = try await ProviderMessageClient.send(Data("status".utf8), timeout: 5) { try session.sendProviderMessage($0, responseHandler: $1) }
        let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        guard let runtime = object?["runtime"] else { throw WARPError.message("无法读取运行中的隧道状态。") }
        return try JSONDecoder().decode(ActiveTunnelState.self, from: JSONSerialization.data(withJSONObject: runtime))
    }
    func waitUntilDisconnected() async throws {
        let deadline = ProcessInfo.processInfo.systemUptime + 20
        while manager.map({ [.connected, .connecting, .reasserting, .disconnecting].contains($0.connection.status) }) == true {
            guard ProcessInfo.processInfo.systemUptime < deadline else { throw WARPError.message("VPN 尚未断开，暂未开始注册和优选。") }
            try await Task.sleep(for: .milliseconds(100))
        }
        refreshStatus()
    }
    func nodeChoiceKey(_ kind: WARPProtocol, family: IPAddressFamily) -> String {
        "node-choice.\(kind.storageKey()):\(family.rawValue)"
    }
    func storeChoice(endpoint: WARPEndpoint, automatic: Bool) {
        automaticSelection = automatic
        AppGroupPreferences.shared.set(automatic ? "auto" : endpoint.id,
            forKey: nodeChoiceKey(endpoint.kind, family: endpoint.family ?? addressFamily))
    }
    func acceptRuntime(_ state: ActiveTunnelState, preservingVerification: Bool = false) {
        guard state.endpoint.matches(state.settings) else { return }
        if runtimeState != state {
            if preservingVerification, verifiedRuntime != nil, verifiedRuntime == runtimeState,
               runtimeState?.sessionID == state.sessionID, runtimeState?.endpoint == state.endpoint { verifiedRuntime = state }
            else { clearConnectionVerification() }
        }
        runtimeState = state; runningSettings = state.settings
        if state.settings.protocolPreference != .glados {
            selected = state.endpoint
        }
        automaticSelection = state.automatic
    }
    func invalidateVerification() { verificationID = UUID(); verifying = false; trace = "" }

    func clearConnectionVerification() {
        verifiedRuntime = nil; connectionLocation = nil; connectionLatency = nil; connectedAt = nil
        stopTrafficPolling()
    }

    func verifyCurrentTunnel(minimumTimeout: Int = 6, allowFallback: Bool = true) async throws -> LiveNodeProbe.Trace {
        guard systemConnected, let runtime = runtimeState else { throw WARPError.message("无法读取隧道状态。") }
        let trace = try await LiveNodeProbe.verify(settings: runtime.settings, minimumTimeout: minimumTimeout, expectWARP: runtime.settings.protocolPreference != .glados, allowFallback: allowFallback)
        try Task.checkCancellation()
        guard manager?.connection.status == .connected, runtimeState == runtime, !stoppingConnection else {
            throw WARPError.message("VPN 已断开。")
        }
        return trace
    }

    func markConnected(_ trace: LiveNodeProbe.Trace) {
        if userInitiatedConnectPending {
            userInitiatedConnectPending = false
            connectSuccessFeedbackCount &+= 1
        }
        splitLogsIPCUnavailable = false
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

    func verifyCandidates(_ candidates: [WARPEndpoint], automatic: Bool, startingConnection: Bool = false) async throws {
        clearConnectionVerification()
        defer { connectionProgress = nil }
        let maxAttempts = automatic ? (startingConnection ? 5 : 3) : 1
        let attempts = Array(candidates.prefix(maxAttempts))
        var rejectedEndpointIDs: [String] = []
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
                        acceptRuntime(try await hotSwitch(to: endpoint, automatic: automatic, failedEndpointIDs: rejectedEndpointIDs))
                    } catch {
                        guard startingConnection, automatic else { throw error }
                        await stopTunnelDisablingOnDemand()
                        try await waitUntilDisconnected()
                        try await startTunnel(to: endpoint, automatic: true)
                        try await waitForTunnel()
                    }
                }
                let trace = try await verifyCurrentTunnel(minimumTimeout: startingConnection ? 6 : 4, allowFallback: startingConnection)
                clearAppFailedEndpoint(endpoint.id)
                markConnected(trace)
                syncConnectionLatency()
                return
            } catch {
                try Task.checkCancellation()
                recordAppFailedEndpoint(endpoint.id)
                rejectedEndpointIDs.append(endpoint.id)
                Diagnostics.record("WARP rejected endpoint=\(endpoint.id): \(error.localizedDescription)", process: "app")
            }
        }
        throw WARPError.message("尝试的节点均未通过 WARP 连通验证。")
    }

    func stopTunnelDisablingOnDemand() async {
        guard let manager else { return }
        if manager.isOnDemandEnabled {
            manager.isOnDemandEnabled = false
            manager.onDemandRules = nil
            try? await manager.saveToPreferences()
        }
        manager.connection.stopVPNTunnel()
    }

    func stopUnverifiedConnection(disableOnDemand: Bool = true) {
        userInitiatedConnectPending = false
        watchdog.stop()
        connectionProgress = nil
        clearConnectionVerification()
        guard let manager else {
            stoppingConnection = false
            return
        }
        stopTask?.cancel()
        let alreadyStopped = manager.connection.status == .disconnected || manager.connection.status == .invalid
        stoppingConnection = !alreadyStopped
        if disableOnDemand && manager.isOnDemandEnabled {
            manager.isOnDemandEnabled = false
            manager.onDemandRules = nil
            stopTask = Task { @MainActor [weak self] in
                defer { self?.stopTask = nil }
                try? await manager.saveToPreferences()
                guard !Task.isCancelled else { return }
                if !alreadyStopped {
                    manager.connection.stopVPNTunnel()
                    try? await Task.sleep(for: .seconds(5))
                    if !Task.isCancelled, let self, self.stoppingConnection {
                        self.stoppingConnection = false
                        try? await self.manager?.loadFromPreferences()
                        self.refreshStatus()
                    }
                } else {
                    self?.stoppingConnection = false
                }
            }
        } else if !alreadyStopped {
            manager.connection.stopVPNTunnel()
            stopTask = Task { @MainActor [weak self] in
                defer { self?.stopTask = nil }
                try? await Task.sleep(for: .seconds(5))
                if !Task.isCancelled, let self, self.stoppingConnection {
                    self.stoppingConnection = false
                    try? await self.manager?.loadFromPreferences()
                    self.refreshStatus()
                }
            }
        } else {
            stopTask = nil
            stoppingConnection = false
        }
    }

    func verifyRestoredTunnel() {
        guard hasLoadedVPNStatus, isPhysicalNetworkSatisfied, systemConnected, !connected, !switching, !measuring, !stoppingConnection, connectionTask == nil,
              let runtime = runtimeState else { return }
        if restoredVerifyFailCount > 0 {
            let cooldown = min(60.0, 8.0 * pow(2.0, Double(min(restoredVerifyFailCount - 1, 3))))
            guard ProcessInfo.processInfo.systemUptime - lastRestoredVerifyFailureUptime >= cooldown else { return }
        }
        connectionTask = Task { [weak self] in
            guard let self else { return }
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
                restoredVerifyFailCount = 0
                lastRestoredVerifyFailureUptime = 0
                storeChoice(endpoint: selected, automatic: runtime.automatic)
            } catch {
                if !Task.isCancelled {
                    restoredVerifyFailCount += 1
                    lastRestoredVerifyFailureUptime = ProcessInfo.processInfo.systemUptime
                    if manager?.isOnDemandEnabled != true {
                        stopUnverifiedConnection(disableOnDemand: false)
                    }
                    fail(error)
                }
            }
        }
    }

    func refreshStatus() {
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
            runningIncludeAllNetworks = false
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
                let wasUserDisconnect = userInitiatedDisconnect
                userInitiatedDisconnect = false
                if foreground && !switching && !scanning && !disconnectingForOptimization && connectionTask == nil && !authorizingVPN && errorMessage == nil {
                    startPreparation(allowOptimization: !wasUserDisconnect && settings.autoConnectAfterOptimization)
                }
            }
        }
        verifyRestoredTunnel()
        resumeRoutingSync()
    }

    func connectAfterOptimizationIfReady() async {
        guard foreground, pendingAutoConnect == generation, !Task.isCancelled else { return }
        pendingAutoConnect = nil
        guard cacheIsFresh, errorMessage == nil else { return }
        await connect()
    }


    func connect() async {
        userInitiatedDisconnect = false
        settingsDebounceTask?.cancel()
        settingsDebounceTask = nil
        secondaryProtocolTask?.cancel()
        secondaryProtocolTask = nil
        if scanning, cacheIsFresh {
            let task = preparationTask
            task?.cancel()
            await task?.value
        }
        guard !preparingApp, !authorizingVPN, connectionTask == nil, !measuring, !switching, !disconnectingForOptimization, !active else { return }
        errorMessage = nil
        if settings.protocolPreference == .glados {
            guard let gladosNode = activeGLaDOSNode else {
                errorMessage = "请先在「设置 -> AnyTLS 节点」导入订阅或添加节点。"
                return
            }
            hideOptimizationStatus = true
            completedOptimizationStage = nil
            connectionProgress = "正在连接"
            userInitiatedConnectPending = true
            stoppingConnection = false
            authorizingVPN = true
            connectionTask = Task { [weak self] in
                guard let self else { return }
                if needsInitialSplitRuleSync {
                    connectionProgress = "正在同步分流规则"
                    _ = await refreshAllSplitRules(onlyDue: true)
                }
                defer {
                    authorizingVPN = false; connectionTask = nil; connectionProgress = nil
                    endBackgroundExecution()
                }
                do {
                    try await startGLaDOSTunnel(to: gladosNode)
                    authorizingVPN = false
                    try await waitForTunnel()
                    for _ in 0..<20 {
                        refreshStatus()
                        if runtimeState != nil { break }
                        try? await Task.sleep(nanoseconds: 150_000_000)
                    }
                    let trace = try await verifyCurrentTunnel(minimumTimeout: 6, allowFallback: false)
                    markConnected(trace)
                } catch {
                    if active { stopUnverifiedConnection() }
                    if !Task.isCancelled { fail(error) }
                }
            }
            await connectionTask?.value
            return
        }
        guard cacheIsFresh, let cache else {
            startPreparation()
            if scanning {
                pendingAutoConnect = generation
            } else {
                pendingAutoConnect = nil
            }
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
        userInitiatedConnectPending = true
        stoppingConnection = false
        authorizingVPN = true
        connectionTask = Task { [weak self] in
            guard let self else { return }
            if needsInitialSplitRuleSync {
                connectionProgress = "正在同步分流规则"
                _ = await refreshAllSplitRules(onlyDue: true)
            }
            defer {
                authorizingVPN = false; connectionTask = nil; connectionProgress = nil
                endBackgroundExecution()
                if !active && errorMessage == nil { startPreparation(allowOptimization: foreground && settings.autoConnectAfterOptimization) }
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

    func waitForTunnel() async throws {
        try await VPNConnectionAwaiter.wait(status: { self.manager?.connection.status ?? .invalid }, refresh: { self.refreshStatus() })
    }

    func startGLaDOSTunnel(to node: AnyTLSNode) async throws {
        stopTask?.cancel()
        stopTask = nil
        trace = ""
        let preferences = settings.connectionSettings
        let encodedSettings = try JSONEncoder().encode(preferences)
        let encodedNode = try JSONEncoder().encode(node)

        func configure(_ target: NETunnelProviderManager) {
            let config = NETunnelProviderProtocol()
            config.providerBundleIdentifier = WARPConfiguration.providerID
            config.serverAddress = "\(node.server):\(node.port)"
            config.providerConfiguration = [
                "primaryKind": "glados",
                "gladosNode": encodedNode,
                "family": preferences.addressFamily.rawValue,
                "settings": encodedSettings,
                "sessionID": UUID().uuidString,
                "automatic": false,
                "appGroup": AppIdentity.effectiveAppGroup
            ]
            config.disconnectOnSleep = false
            let strictLockdown = preferences.privacyMode == .strict
                && (preferences.routing.mode == .global || splitRuleConfig.finalAction != .direct)
            self.runningIncludeAllNetworks = strictLockdown
            config.includeAllNetworks = strictLockdown
            config.excludeLocalNetworks = !strictLockdown
            target.protocolConfiguration = config
            target.localizedDescription = AppIdentity.vpnDisplayDescription
            target.isEnabled = true
            target.isOnDemandEnabled = settings.onDemandEnabled
            target.onDemandRules = settings.onDemandEnabled ? [NEOnDemandRuleConnect()] : nil
        }

        if self.manager == nil && self.managersLoadTimedOut {
            if let existing = try? await Self.loadManagersWithTimeout(seconds: 6.0),
               let found = existing.first(where: { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == WARPConfiguration.providerID }) {
                self.manager = found
                self.managersLoadTimedOut = false
            }
        }
        let manager = self.manager ?? NETunnelProviderManager()
        configure(manager)
        do {
            try await VPNAuthorizationFlow.start(save: { try await manager.saveToPreferences() },
                reload: { try await manager.loadFromPreferences(); self.manager = manager },
                start: { try Task.checkCancellation(); try manager.connection.startVPNTunnel() })
        } catch let err as NEVPNError where err.code == .configurationInvalid || err.code == .configurationStale {
            let fresh = NETunnelProviderManager()
            configure(fresh)
            try await VPNAuthorizationFlow.start(save: { try await fresh.saveToPreferences() },
                reload: { try await fresh.loadFromPreferences(); self.manager = fresh },
                start: { try Task.checkCancellation(); try fresh.connection.startVPNTunnel() })
        }
        message = "正在建立 AnyTLS 隧道 (\(node.localizedDisplayName))"
        refreshStatus()
    }

    func startTunnel(to endpoint: WARPEndpoint, automatic: Bool) async throws {
        stopTask?.cancel()
        stopTask = nil
        trace = ""
        let preferences = settings.connectionSettings
        guard endpoint.matches(preferences) else { throw WARPError.message("隧道设置与节点不匹配。") }
        let encodedSettings = try JSONEncoder().encode(preferences)
        let encodedEndpoint = try JSONEncoder().encode(endpoint)

        func configure(_ target: NETunnelProviderManager) {
            let config = NETunnelProviderProtocol()
            config.providerBundleIdentifier = WARPConfiguration.providerID
            config.serverAddress = endpoint.transportEndpoint.address
            var providerConfig: [String: Any] = ["host": endpoint.host, "port": endpoint.port, "kind": endpoint.kind.rawValue,
                "family": preferences.addressFamily.rawValue, "settings": encodedSettings, "endpoint": encodedEndpoint,
                "sessionID": UUID().uuidString, "automatic": automatic, "appGroup": AppIdentity.effectiveAppGroup]
            let initialFailed = collectFailedEndpointIDs(excluding: endpoint.id)
            if !initialFailed.isEmpty {
                providerConfig["failedEndpointIDs"] = initialFailed
            }
            config.providerConfiguration = providerConfig
            config.disconnectOnSleep = false
            let strictLockdown = preferences.privacyMode == .strict
                && (preferences.routing.mode == .global || splitRuleConfig.finalAction != .direct)
            self.runningIncludeAllNetworks = strictLockdown
            config.includeAllNetworks = strictLockdown
            config.excludeLocalNetworks = !strictLockdown
            target.protocolConfiguration = config
            target.localizedDescription = AppIdentity.vpnDisplayDescription
            target.isEnabled = true
            target.isOnDemandEnabled = settings.onDemandEnabled
            target.onDemandRules = settings.onDemandEnabled ? [NEOnDemandRuleConnect()] : nil
        }

        if self.manager == nil && self.managersLoadTimedOut {
            if let existing = try? await Self.loadManagersWithTimeout(seconds: 6.0),
               let found = existing.first(where: { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == WARPConfiguration.providerID }) {
                self.manager = found
                self.managersLoadTimedOut = false
            }
        }
        let manager = self.manager ?? NETunnelProviderManager()
        configure(manager)
        do {
            try await VPNAuthorizationFlow.start(save: { try await manager.saveToPreferences() },
                reload: { try await manager.loadFromPreferences(); self.manager = manager },
                start: { try Task.checkCancellation(); try manager.connection.startVPNTunnel() })
        } catch let err as NEVPNError where err.code == .configurationInvalid || err.code == .configurationStale {
            // Recover automatically if the user removed the VPN profile in iOS Settings.
            Diagnostics.record("VPN profile stale/invalid (code=\(err.code.rawValue)); recreating manager", process: "app")
            let fresh = NETunnelProviderManager()
            configure(fresh)
            try await VPNAuthorizationFlow.start(save: { try await fresh.saveToPreferences() },
                reload: { try await fresh.loadFromPreferences(); self.manager = fresh },
                start: { try Task.checkCancellation(); try fresh.connection.startVPNTunnel() })
        }
        message = "正在建立 \(endpoint.kind.detail) 隧道"
        refreshStatus()
    }

    func disconnect() {
        userInitiatedDisconnect = true
        userInitiatedConnectPending = false
        pendingAutoConnect = nil; measurementTask?.cancel(); connectionTask?.cancel()
        invalidateVerification(); stopUnverifiedConnection()
        message = "正在断开隧道"
    }

}

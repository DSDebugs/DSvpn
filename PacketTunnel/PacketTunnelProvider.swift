import Darwin
import Foundation
import NetworkExtension

/// Pure Native L3 PacketTunnelProvider powered by Rust BoringTun + Apple NWUDPSession.
/// Zero Go runtime, zero Mihomo, zero gVisor: ~5-9 MiB RSS at full line rate.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let queue = DispatchQueue(label: AppIdentity.tunnelQueueLabel)
    private var nativeL3: NativeL3Tunnel?
    private var selected: WARPEndpoint?
    private var started: Date?
    private var preferences = UserSettings()
    private var appliedMTU: Int?
    private var tunOpenCount = 0
    private var runtimeState: ActiveTunnelState?
    private var runningCache: NodeCache?
    private let runtimeStore = ActiveTunnelStore()
    private var lastFlushedSessionBytes: UInt64 = 0
    private var trafficFlushTimer: DispatchSourceTimer?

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
                Diagnostics.rotatePreservingTail("tunnel", maxLines: 40)
                guard let config = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
                      let endpoint = WARPEndpoint.fromProviderConfiguration(config),
                      let family = IPAddressFamily(rawValue: config["family"] as? String ?? "ipv4") else {
                    throw WARPError.message("缺少节点配置。")
                }
                let kind = endpoint.kind
                var preferences = UserSettings(); preferences.addressFamily = family; preferences.tunnelProtocol = kind
                if let data = config["settings"] as? Data { preferences = try JSONDecoder().decode(UserSettings.self, from: data).validated() }
                guard preferences.addressFamily == family, endpoint.matches(preferences) else { throw WARPError.message("隧道设置与节点不匹配。") }
                let latest = try? UserSettings.load()
                if let latest { preferences.routing = latest.routing }
                self.preferences = preferences
                guard let account = try KeychainAccountStore().load(kind), account.isRegistered,
                      let cache = try NodeCacheStore().load(for: preferences), cache.canExport(for: account, family: family),
                      cache.results.contains(where: { $0.endpoint == endpoint }) else {
                    throw WARPError.message("注册身份或节点缓存无效，请打开应用自动更新。")
                }
                selected = endpoint
                let buildNum = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") ?? "?"
                Diagnostics.record("start build=\(buildNum) endpoint=\(endpoint.id) engine=native-l3", process: "tunnel")

                let mtu = preferences.effectiveMTU
                let settings = try TunnelNetworkSettings.makeNativeL3(endpoint: endpoint, account: account, mtu: mtu, preferences: preferences)
                try applyNetworkSettings(settings)
                appliedMTU = mtu
                tunOpenCount += 1

                lastFlushedSessionBytes = 0
                let engine = NativeL3Tunnel(provider: self)
                engine.reloadPacketFilter(splitMode: preferences.routing.mode == .split)
                try engine.start(endpoint: endpoint, account: account)
                nativeL3 = engine
                startTrafficFlushTimer()

                started = Date()
                var state = ActiveTunnelState(sessionID: (config["sessionID"] as? String).flatMap(UUID.init(uuidString:)) ?? UUID(),
                    startedAt: started!, endpoint: endpoint, settings: preferences, automatic: config["automatic"] as? Bool ?? true)
                state.tunOpenCount = tunOpenCount
                state.routingRevision = preferences.routing.mode == .split ? (SplitRuleStore.shared.loadCompiled()?.revision ?? "l3-\(preferences.routing.region.rawValue)") : nil
                try runtimeStore.save(state)
                runtimeState = state
                runningCache = cache
                let rssMB = Self.processMemoryFootprint() / 1_048_576
                Diagnostics.record("tunnel started core=BoringTun-L3 mtu=\(mtu) routing=\(preferences.routing.mode.rawValue) rss=\(rssMB)MiB", process: "tunnel")
                completionHandler(nil)
            } catch {
                cleanup()
                Diagnostics.record("start failed: \(error.localizedDescription)", process: "tunnel")
                completionHandler(error)
            }
        }
    }

    private func startTrafficFlushTimer() {
        trafficFlushTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 10, repeating: 10, leeway: .seconds(2))
        timer.setEventHandler { [weak self] in
            _ = self?.flushTrafficStats()
        }
        timer.resume()
        trafficFlushTimer = timer
    }

    @discardableResult
    private func flushTrafficStats() -> TrafficStats {
        let s = nativeL3?.snapshot()
        let sessionTotal = (s?.rxBytes ?? 0) &+ (s?.txBytes ?? 0)
        let delta = sessionTotal >= lastFlushedSessionBytes ? sessionTotal - lastFlushedSessionBytes : 0
        lastFlushedSessionBytes = sessionTotal
        return TrafficStatsStore.shared.add(deltaBytes: delta)
    }

    private func applyNetworkSettings(_ settings: NEPacketTunnelNetworkSettings) throws {
        let semaphore = DispatchSemaphore(value: 0)
        let resultBox = LockedBox<Error?>(nil)
        setTunnelNetworkSettings(settings) { error in
            resultBox.set(error)
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + 10) == .success else {
            throw WARPError.message("应用隧道网络设置超时。")
        }
        if let settingsError = resultBox.get() { throw settingsError }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async { [self] in
            Diagnostics.record("stop reason=\(reason.rawValue)", process: "tunnel")
            cleanup()
            completionHandler()
        }
    }

    private func cleanup() {
        trafficFlushTimer?.cancel()
        trafficFlushTimer = nil
        _ = flushTrafficStats()
        nativeL3?.stop()
        nativeL3 = nil
        lastFlushedSessionBytes = 0
        if let runtimeState {
            try? runtimeStore.remove(sessionID: runtimeState.sessionID)
        }
        runtimeState = nil; runningCache = nil; tunOpenCount = 0; started = nil
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        queue.async { [self] in
            if messageData == Data("traffic".utf8) {
                let stats = flushTrafficStats()
                let reply: [String: Any] = ["today": stats.todayBytes, "total": stats.totalBytes]
                completionHandler?(try? JSONSerialization.data(withJSONObject: reply))
                return
            }
            if messageData != Data("status".utf8) {
                guard messageData.count <= 16 * 1024, let request = try? JSONDecoder().decode(TunnelSwitchRequest.self, from: messageData) else {
                    completionHandler?(try? JSONSerialization.data(withJSONObject: ["error": LocalizedText("无效的切换请求。").localized()])); return
                }
                let reply: TunnelSwitchReply
                do {
                    let state = try switchNode(request)
                    reply = TunnelSwitchReply(requestID: request.id, success: true, state: state, error: nil)
                } catch {
                    let fatal = (error as? TunnelSwitchFailure)?.restored == false
                    reply = TunnelSwitchReply(requestID: request.id, success: false, state: fatal ? nil : runtimeState, error: error.localizedDescription)
                    Diagnostics.record("hot switch failed restored=\(!fatal): \(error.localizedDescription)", process: "tunnel")
                    if fatal { cancelTunnelWithError(error) }
                }
                completionHandler?(try? JSONEncoder().encode(reply)); return
            }
            let s = nativeL3?.snapshot()
            var reply: [String: Any] = [
                "core": "BoringTun-L3",
                "endpoint": selected?.id ?? "",
                "family": selected?.family?.rawValue ?? "",
                "started": started?.timeIntervalSince1970 ?? 0,
                "mtu": appliedMTU ?? 0,
                "dnsIssued": !preferences.doNotSetDNS,
                "dnsLeakProtection": preferences.dnsLeakProtection,
                "packetsFromSystem": s?.packetsFromSystem ?? 0,
                "packetsToSystem": s?.packetsToSystem ?? 0,
                "memoryBytes": Self.processMemoryFootprint(),
                "logs": Diagnostics.read("tunnel")
            ]
            if let runtimeState, let data = try? JSONEncoder().encode(runtimeState), let object = try? JSONSerialization.jsonObject(with: data) {
                reply["runtime"] = object
            }
            completionHandler?(try? JSONSerialization.data(withJSONObject: reply))
        }
    }

    private func switchNode(_ request: TunnelSwitchRequest) throws -> ActiveTunnelState {
        guard let previous = runtimeState, let nativeL3 else { throw WARPError.message("隧道尚未就绪。") }
        try request.validate(current: previous)
        if previous.lastRequestID == request.id { return previous }
        let target = request.endpoint
        var nextPreferences = preferences.forProtocol(target.kind).withCachePolicy(from: try? UserSettings.load())
        if let routing = request.routing { nextPreferences.routing = routing.preferences }
        guard let account = try KeychainAccountStore().load(target.kind) else {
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
        let routingChanged = request.routing != nil || nextPreferences.routing != preferences.routing
        if target != previous.endpoint || routingChanged {
            let mtu = nextPreferences.effectiveMTU
            nativeL3.reloadPacketFilter(splitMode: nextPreferences.routing.mode == .split)
            if target != previous.endpoint {
                let unionSettings = try TunnelNetworkSettings.makeNativeL3(endpoint: previous.endpoint, account: account,
                    mtu: mtu, preferences: nextPreferences, additionalEndpoints: [target])
                try applyNetworkSettings(unionSettings)
                try nativeL3.switchEndpoint(to: target, account: account)
            }
            let finalSettings = try TunnelNetworkSettings.makeNativeL3(endpoint: target, account: account,
                mtu: mtu, preferences: nextPreferences)
            try applyNetworkSettings(finalSettings)
            appliedMTU = mtu
        }
        next.routingRevision = nextPreferences.routing.mode == .split ? (SplitRuleStore.shared.loadCompiled()?.revision ?? "l3-\(nextPreferences.routing.region.rawValue)") : nil
        try runtimeStore.save(next)
        selected = target; preferences = nextPreferences; runtimeState = next; runningCache = cache
        Diagnostics.record("hot switch session=\(next.sessionID) revision=\(next.revision) endpoint=\(target.id) engine=native-l3", process: "tunnel")
        return next
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        queue.async { [self] in
            _ = flushTrafficStats()
            completionHandler()
        }
    }
    override func wake() { Diagnostics.record("device wake", process: "tunnel") }
}

private final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T
    init(_ value: T) { self.value = value }
    func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
    func set(_ newValue: T) { lock.lock(); value = newValue; lock.unlock() }
}

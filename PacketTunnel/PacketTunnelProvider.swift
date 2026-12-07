import Clash
import Foundation
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let queue = DispatchQueue(label: AppIdentity.tunnelQueueLabel)
    private var core: ClashBoxService?
    private var platform: CorePlatform?
    private var bridge: PacketFlowBridge?
    private var selected: WARPEndpoint?
    private var started: Date?
    private var preferences = UserSettings()
    private var physicalDNS: [String] = []
    private var appliedMTU: Int?
    private var tunDNSAddress = ""
    private var tunOpenCount = 0
    private var installedOuterHosts = Set<String>()
    private var runtimeState: ActiveTunnelState?
    private var runningCache: NodeCache?
    private var runningConfiguration = ""
    private let runtimeStore = ActiveTunnelStore()
    private let routingStore = RoutingRuleStore()
    private var memoryPressureSource: DispatchSourceMemoryPressure?
    private var memoryGuardTimer: DispatchSourceTimer?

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
                physicalDNS = TunnelNetworkSettings.parseSystemDNS(ClashSystemResolverLines())
                let cachePolicy = preferences.withCachePolicy(from: latest)
                guard let account = try KeychainAccountStore().load(kind), account.isRegistered,
                      let cache = try NodeCacheStore().load(for: preferences), cache.canExport(for: account, family: family),
                      cache.results.contains(where: { $0.endpoint == endpoint }) else {
                    throw WARPError.message("注册身份或节点缓存无效，请打开应用自动更新。")
                }
                selected = endpoint
                Diagnostics.record("start build=\(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") ?? "?") endpoint=\(endpoint.id)", process: "tunnel")
                let platform = CorePlatform(isExtension: true)
                self.platform = platform
                platform.failure = { [weak self] message in self?.cancelTunnelWithError(WARPError.message(LocalizedText(message))) }
                platform.openTunnel = { [weak self] options in
                    guard let self else { throw CancellationError() }
                    return try self.openTunnel(options)
                }
                try platform.prepare(family: family)
                try CoreRuntime.setup(isExtension: true, family: family, mtu: preferences.effectiveMTU)
                var error: NSError?
                guard let service = ClashNewService(platform, &error) else { throw error ?? WARPError.message("内核创建失败") }
                core = service
                var routing = preferences.routing.mode == .split ? try? routingStore.current(region: preferences.routing.region) : nil
                var content = try WARPConfiguration.render(endpoints: [endpoint], selected: endpoint,
                    account: account, tunnel: true, family: family, settings: preferences, routing: routing)
                if routing != nil, !ClashCheckConfig(content, &error) {
                    Diagnostics.record("split routing unavailable: \(error?.localizedDescription ?? "invalid configuration")", process: "tunnel")
                    routing = nil
                    content = try WARPConfiguration.render(endpoints: [endpoint], selected: endpoint,
                        account: account, tunnel: true, family: family, settings: preferences)
                }
                try service.start(content)
                started = Date()
                runningConfiguration = content
                var state = ActiveTunnelState(sessionID: (config["sessionID"] as? String).flatMap(UUID.init(uuidString:)) ?? UUID(),
                    startedAt: started!, endpoint: endpoint, settings: preferences, automatic: config["automatic"] as? Bool ?? true)
                state.tunOpenCount = tunOpenCount
                state.routingRevision = routing?.revision
                try runtimeStore.save(state)
                runtimeState = state
                runningCache = cache
                startMemoryGuards()
                Diagnostics.record("tunnel started core=\(ClashVersion()) rss=\(ClashMemoryFootprint() / 1_048_576)MiB", process: "tunnel")
                completionHandler(nil)
            } catch {
                cleanup()
                Diagnostics.record("start failed: \(error.localizedDescription)", process: "tunnel")
                completionHandler(error)
            }
        }
    }

    private func openTunnel(_ options: any ClashTunOptionsProtocol) throws -> Int32 {
        guard let selected else { throw WARPError.message("缺少隧道端点。") }
        let settings = try TunnelNetworkSettings.make(endpoint: selected, mtu: Int(options.getMTU()),
            dnsAddress: options.getDNSServerAddress().value, preferences: preferences, systemDNS: physicalDNS)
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
        appliedMTU = Int(options.getMTU())
        tunDNSAddress = try options.getDNSServerAddress().value
        tunOpenCount += 1
        installedOuterHosts = [selected.transportEndpoint.host]
        let made = PacketFlowBridge(packetFlow: packetFlow, maxPendingPackets: 64, maxPendingBytes: 128 * 1024,
            logLine: { Diagnostics.record($0, process: "tunnel") }) { [weak self] error in
                self?.cancelTunnelWithError(error)
            }
        let descriptor = try made.start()
        bridge = made
        Diagnostics.record("public packet bridge ready MTU=\(options.getMTU())", process: "tunnel")
        return descriptor
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async { [self] in
            Diagnostics.record("stop reason=\(reason.rawValue)", process: "tunnel")
            cleanup()
            completionHandler()
        }
    }

    private func startMemoryGuards() {
        stopMemoryGuards()
        let pressure = DispatchSource.makeMemoryPressureSource(eventMask: [.warning, .critical], queue: queue)
        pressure.setEventHandler { [weak self] in
            guard self != nil else { return }
            let event = pressure.data
            let level = event.contains(.critical) ? "critical" : "warning"
            let beforeMB = ClashMemoryFootprint() / 1_048_576
            ClashFreeMemory()
            let afterMB = ClashMemoryFootprint() / 1_048_576
            Diagnostics.record("memory pressure (\(level)) rss=\(beforeMB)MiB -> \(afterMB)MiB", process: "tunnel")
        }
        pressure.resume()
        memoryPressureSource = pressure

        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 5, repeating: 5, leeway: .seconds(1))
        timer.setEventHandler { [weak self] in
            guard let self, self.core != nil else { return }
            let bytes = ClashMemoryFootprint()
            if bytes >= 28 * 1_048_576 {
                let beforeMB = bytes / 1_048_576
                ClashFreeMemory()
                let afterMB = ClashMemoryFootprint() / 1_048_576
                Diagnostics.record("memory guard high-water rss=\(beforeMB)MiB -> \(afterMB)MiB", process: "tunnel")
            }
        }
        timer.resume()
        memoryGuardTimer = timer
    }

    private func stopMemoryGuards() {
        memoryPressureSource?.cancel()
        memoryPressureSource = nil
        memoryGuardTimer?.cancel()
        memoryGuardTimer = nil
    }

    private func cleanup() {
        stopMemoryGuards()
        if let runtimeState {
            try? runtimeStore.remove(sessionID: runtimeState.sessionID)
        }
        runtimeState = nil; runningCache = nil; runningConfiguration = ""; tunOpenCount = 0; installedOuterHosts = []
        try? core?.close(); core = nil
        bridge?.stop(); bridge = nil
        platform?.shutdown(); platform = nil
        started = nil
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        queue.async { [self] in
            if messageData == Data("traffic".utf8) {
                let snapshot = bridge?.snapshot()
                let reply: [String: Any] = [
                    "rx": snapshot?.bytesToSystem ?? 0,
                    "tx": snapshot?.bytesFromSystem ?? 0
                ]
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
            let snapshot = bridge?.snapshot()
            var reply: [String: Any] = ["core": ClashVersion(), "endpoint": selected?.id ?? "", "family": selected?.family?.rawValue ?? "",
                "started": started?.timeIntervalSince1970 ?? 0, "mtu": appliedMTU ?? 0,
                "dnsIssued": !preferences.doNotSetDNS, "dnsLeakProtection": preferences.dnsLeakProtection,
                "packetsFromSystem": snapshot?.packetsFromSystem ?? 0,
                "packetsToSystem": snapshot?.packetsToSystem ?? 0,
                "memoryBytes": ClashMemoryFootprint(), "logs": Diagnostics.read("tunnel")]
            if let runtimeState, let data = try? JSONEncoder().encode(runtimeState), let object = try? JSONSerialization.jsonObject(with: data) {
                reply["runtime"] = object
            }
            completionHandler?(try? JSONSerialization.data(withJSONObject: reply))
        }
    }

    private func switchNode(_ request: TunnelSwitchRequest) throws -> ActiveTunnelState {
        guard let previous = runtimeState, let core, !runningConfiguration.isEmpty else { throw WARPError.message("隧道尚未就绪。") }
        try request.validate(current: previous)
        if previous.lastRequestID == request.id { return previous }
        let target = request.endpoint
        var nextPreferences = preferences.forProtocol(target.kind).withCachePolicy(from: try? UserSettings.load())
        if let layers = target.route?.layers { nextPreferences.warpLayers = layers }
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
        let revision = request.routing == nil ? previous.routingRevision : request.routing?.revision
        let routing = try revision.map { try routingStore.snapshot(region: nextPreferences.routing.region, revision: $0) }
        var next = previous.selecting(target, automatic: request.automatic, requestID: request.id, settings: nextPreferences)
        next.routingRevision = routing?.revision
        let rulesChanged = next.routingRevision != previous.routingRevision
            || next.routingRevision != nil && next.settings.routing.region != previous.settings.routing.region
        if target != previous.endpoint || rulesChanged {
            let oldContent = runningConfiguration
            let content = try WARPConfiguration.render(endpoints: [target], selected: target, account: account,
                tunnel: true, family: nextPreferences.addressFamily, settings: nextPreferences, routing: routing)
            let transaction = TunnelSwitchTransaction(
                installUnionRoutes: { try self.installRoutes(previous.endpoint, additional: [target]) },
                closeConnections: {
                    ClashCloseAllConnections()
                    // Retire unreferenced WG adapters promptly, including their periodic keepalives.
                    ClashFreeMemory()
                },
                reloadTarget: { try self.reload(core, content: content) },
                installTargetRoutes: { try self.installRoutes(target) },
                saveTarget: { try self.runtimeStore.save(next) },
                reloadPrevious: { try self.reload(core, content: oldContent) },
                installPreviousRoutes: { try self.installRoutes(previous.endpoint) },
                savePrevious: { try self.runtimeStore.save(previous) })
            try transaction.perform()
            runningConfiguration = content
        } else { try runtimeStore.save(next) }
        selected = target; preferences = nextPreferences; runtimeState = next; runningCache = cache
        Diagnostics.record("hot switch session=\(next.sessionID) revision=\(next.revision) endpoint=\(target.id) tunOpens=\(tunOpenCount)", process: "tunnel")
        return next
    }

    private func reload(_ service: ClashBoxService, content: String) throws {
        guard let outcome = service.reloadClassified(content) else {
            throw TunnelReloadFailure(message: "内核未返回重载状态。", mayHaveChangedCore: true)
        }
        guard outcome.errorClass.isEmpty || outcome.errorClass == "committed" else {
            throw TunnelReloadFailure(message: LocalizedText(outcome.message), mayHaveChangedCore: !["config", "memory", "restart"].contains(outcome.errorClass))
        }
    }

    private func installRoutes(_ endpoint: WARPEndpoint, additional: [WARPEndpoint] = []) throws {
        guard let appliedMTU else { throw WARPError.message("隧道网络设置尚未就绪。") }
        let hosts = Set(([endpoint] + additional).map { $0.transportEndpoint.host })
        guard hosts != installedOuterHosts else { return }
        let settings = try TunnelNetworkSettings.make(endpoint: endpoint, mtu: appliedMTU, dnsAddress: tunDNSAddress,
            preferences: preferences, systemDNS: physicalDNS, additionalEndpoints: additional)
        let semaphore = DispatchSemaphore(value: 0)
        let resultBox = LockedBox<Error?>(nil)
        installedOuterHosts = [] // A failed OS update must force the rollback to reinstall old routes.
        setTunnelNetworkSettings(settings) { error in
            resultBox.set(error)
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + 10) == .success else {
            throw WARPError.message("更新隧道路由设置超时。")
        }
        if let failure = resultBox.get() { throw failure }
        installedOuterHosts = hosts
    }

    override func sleep(completionHandler: @escaping () -> Void) { completionHandler() }
    override func wake() { Diagnostics.record("device wake", process: "tunnel") }
}

private final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T
    init(_ value: T) { self.value = value }
    func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
    func set(_ newValue: T) { lock.lock(); value = newValue; lock.unlock() }
}

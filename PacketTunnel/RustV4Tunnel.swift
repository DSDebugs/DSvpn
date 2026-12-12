import Darwin
import DSVPNL3
import Foundation
import Network
import NetworkExtension

private func rustV4TunTxCallback(
    _ ctx: UnsafeMutableRawPointer?,
    _ data: UnsafePointer<UInt8>,
    _ len: Int,
    _ family: UInt8
) {
    guard let ctx, len > 0 else { return }
    let tunnel = Unmanaged<RustV4Tunnel>.fromOpaque(ctx).takeUnretainedValue()
    let pkt = Data(bytes: data, count: len)
    let proto = NSNumber(value: family == 6 ? AF_INET6 : AF_INET)
    tunnel.writePacketToFlow(pkt, proto: proto)
}

/// Pure-Rust v4.0.0 PacketTunnel data plane powered by single-thread Tokio + meow-lwip + BoringTun + daachorse.
final class RustV4Tunnel: @unchecked Sendable {
    struct TrafficSnapshot {
        let packetsFromSystem: UInt64
        let packetsToSystem: UInt64
        let rxBytes: UInt64
        let txBytes: UInt64
    }

    struct HealthSnapshot {
        let txPackets: UInt64
        let rxPackets: UInt64
        let isRecentlyActive: Bool
    }

    private struct RustEngineConfigJSON: Encodable {
        let private_key_b64: String
        let peer_public_key_b64: String
        let reserved: [UInt8]
        let endpoint_host: String
        let endpoint_port: UInt16
        let is_awg: Bool
        let warp_ipv4: String
        let warp_ipv6: String?
        let mtu: UInt16
        let is_global_mode: Bool
        let final_action: UInt8
        let use_ipv6_fakeip: Bool
        let block_external_dns: Bool
        let allowed_dns_ipv4s: [String]
        let direct_dns_servers: [String]
        let idx_path: String?
        let if_index: UInt32
        let socks5_host: String?
        let socks5_port: UInt16
        let socks5_user: String?
        let socks5_pass: String?
        let primary_slot_kind: String
        let primary_anytls: RustOutboundSlotConfig?
        let outbound_slots: [RustOutboundSlotConfig]
    }

    private struct RustLogItem: Decodable {
        let timestamp: Double
        let host: String
        let action: String
        let match_type: String
    }

    private weak var provider: NEPacketTunnelProvider?
    private let lock = NSLock()
    private var engine: OpaquePointer?
    private var currentMTU: UInt16 = 1280
    private var preferences = UserSettings()
    private var isGlobalMode = true
    private var finalActionCode: UInt8 = 1
    private var running = false
    private var policyTransition = false
    private var lastRxPacketsObserved: UInt64 = 0
    private var lastRxActivityUptime: TimeInterval = 0

    private let pathMonitor = NWPathMonitor()
    private var cachedWifiIfIndex: UInt32 = 0
    private var cachedCellularIfIndex: UInt32 = 0
    private var cachedOtherIfIndex: UInt32 = 0
    private var monitorActiveIfIndex: UInt32 = 0
    private let writeLock = NSLock()
    private let tunWriteQueue = DispatchQueue(label: "com.DSVPN.RustV4Tunnel.tunWrite", qos: .userInteractive)
    private var pendingWritePackets: [Data] = []
    private var pendingWriteProtos: [NSNumber] = []
    private var writeFlushScheduled = false

    init(provider: NEPacketTunnelProvider) {
        self.provider = provider
        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let wifiIdx = UInt32(max(0, path.availableInterfaces.first(where: { $0.type == .wifi })?.index ?? 0))
            let cellIdx = UInt32(max(0, path.availableInterfaces.first(where: { $0.type == .cellular })?.index ?? 0))
            let otherIdx = UInt32(max(0, (path.availableInterfaces.first(where: { $0.type == .wiredEthernet })
                ?? path.availableInterfaces.first(where: { $0.type != .loopback }))?.index ?? 0))
            let activeIdx: UInt32
            if path.usesInterfaceType(.cellular), cellIdx > 0 {
                activeIdx = cellIdx
            } else if path.usesInterfaceType(.wifi), wifiIdx > 0 {
                activeIdx = wifiIdx
            } else if path.usesInterfaceType(.wiredEthernet), otherIdx > 0 {
                activeIdx = otherIdx
            } else {
                activeIdx = wifiIdx > 0 ? wifiIdx : (cellIdx > 0 ? cellIdx : otherIdx)
            }
            self.lock.lock()
            self.cachedWifiIfIndex = wifiIdx
            self.cachedCellularIfIndex = cellIdx
            self.cachedOtherIfIndex = otherIdx
            self.monitorActiveIfIndex = activeIdx
            self.lock.unlock()
        }
        pathMonitor.start(queue: DispatchQueue(label: "com.DSVPN.RustV4Tunnel.pathMonitor", qos: .utility))
    }

    deinit {
        pathMonitor.cancel()
        stop()
    }

    func configureMTU(_ mtu: Int) {
        lock.lock()
        currentMTU = UInt16(max(1200, min(1500, mtu)))
        lock.unlock()
    }

    func configurePrivacy(preferences: UserSettings) {
        lock.lock()
        self.preferences = preferences
        lock.unlock()
    }

    func installPolicy(_ policy: ProviderRoutingPolicy, preferences: UserSettings) {
        lock.lock()
        self.preferences = preferences
        switch policy {
        case .global:
            self.isGlobalMode = true
            self.finalActionCode = 1
        case .split(let index):
            self.isGlobalMode = false
            self.finalActionCode = index.finalAction == .direct ? 0 : (index.finalAction == .reject ? 2 : 1)
        }
        let eng = self.engine
        let isGlobal = self.isGlobalMode
        let fa = self.finalActionCode
        lock.unlock()

        if let eng {
            let idxPath = (try? SplitRuleStore.shared.indexURL().path)
            if let idxPath {
                idxPath.withCString { cstr in
                    _ = dsvpn_v4_reload_rules(eng, cstr, isGlobal ? 1 : 0, fa)
                }
            } else {
                _ = dsvpn_v4_reload_rules(eng, nil, isGlobal ? 1 : 0, fa)
            }
        }
    }

    func setPolicyTransition(_ active: Bool) {
        lock.lock()
        policyTransition = active
        lock.unlock()
    }

    func start(endpoint: WARPEndpoint, account: WARPAccount) throws {
        let jsonStr = try buildConfigJSON(endpoint: endpoint, account: account)
        try startEngine(withConfigJSON: jsonStr)
    }

    func start(anyTLSNode: AnyTLSNode) throws {
        let jsonStr = try buildAnyTLSConfigJSON(node: anyTLSNode)
        try startEngine(withConfigJSON: jsonStr)
    }

    private func startEngine(withConfigJSON jsonStr: String) throws {
        let ptr: OpaquePointer? = jsonStr.withCString { cstr in
            let ctx = Unmanaged.passUnretained(self).toOpaque()
            return dsvpn_v4_start(cstr, rustV4TunTxCallback, ctx)
        }
        guard let ptr else {
            throw WARPError.message("Rust v4.0 引擎启动失败。")
        }
        lock.lock()
        if let old = engine {
            dsvpn_v4_stop(old)
        }
        engine = ptr
        running = true
        lastRxPacketsObserved = 0
        lastRxActivityUptime = ProcessInfo.processInfo.systemUptime
        lock.unlock()

        startReadingPacketFlow()
    }

    func stop() {
        lock.lock()
        running = false
        let eng = engine
        engine = nil
        lock.unlock()
        if let eng {
            dsvpn_v4_stop(eng)
        }
    }

    func switchEndpoint(to endpoint: WARPEndpoint, account: WARPAccount) throws {
        let jsonStr = try buildConfigJSON(endpoint: endpoint, account: account)
        lock.lock()
        let eng = engine
        lock.unlock()
        guard let eng else {
            throw WARPError.message("引擎未运行。")
        }
        let rc = jsonStr.withCString { cstr in
            dsvpn_v4_switch_endpoint(eng, cstr)
        }
        if rc != 0 {
            throw WARPError.message("切换节点失败。")
        }
    }

    func reconnectForWake(reason _: String, isExpensive: Bool? = nil) {
        lock.lock()
        let eng = engine
        lock.unlock()
        guard let eng else { return }
        _ = dsvpn_v4_reconnect_udp(eng, currentInterfaceIndex(isExpensive: isExpensive))
    }

    func enterSleep() {
        lock.lock()
        let eng = engine
        lock.unlock()
        if let eng {
            dsvpn_v4_set_sleep(eng, 1)
        }
    }

    func exitSleepAndWake(reason: String, isExpensive: Bool? = nil) {
        lock.lock()
        let eng = engine
        lock.unlock()
        if let eng {
            dsvpn_v4_set_sleep(eng, 0)
            _ = dsvpn_v4_reconnect_udp(eng, currentInterfaceIndex(isExpensive: isExpensive))
        }
    }

    func trimMemory() {
        lock.lock()
        let eng = engine
        lock.unlock()
        if let eng {
            dsvpn_v4_trim_memory(eng)
        }
    }

    struct EngineErrorStats: Equatable {
        let wgHandshakeFailures: UInt64
        let wgDecryptErrors: UInt64
        let udpIOErrors: UInt64
        let dnsDirectFallbacks: UInt64
        let dnsDirectTimeouts: UInt64
        let dnsProxyTimeouts: UInt64
        let tcpPoolDrops: UInt64
        let udpNatDrops: UInt64
        let socks5Errors: UInt64
        let dnsDirectQueries: UInt64
        let dnsProxyQueries: UInt64
        let uptimeMs: UInt64
        let lastRxAgeMs: UInt64

        static let zero = EngineErrorStats(
            wgHandshakeFailures: 0,
            wgDecryptErrors: 0,
            udpIOErrors: 0,
            dnsDirectFallbacks: 0,
            dnsDirectTimeouts: 0,
            dnsProxyTimeouts: 0,
            tcpPoolDrops: 0,
            udpNatDrops: 0,
            socks5Errors: 0,
            dnsDirectQueries: 0,
            dnsProxyQueries: 0,
            uptimeMs: 0,
            lastRxAgeMs: 0
        )

        var anomalyCountersEqualKey: [UInt64] {
            [wgHandshakeFailures, wgDecryptErrors, udpIOErrors, dnsDirectFallbacks, dnsDirectTimeouts,
             dnsProxyTimeouts, tcpPoolDrops, udpNatDrops, socks5Errors]
        }

        var telemetryString: String {
            let upSec = uptimeMs / 1000
            return "uptime=\(upSec)s lastRxAge=\(lastRxAgeMs)ms dnsDirect=\(dnsDirectQueries)(fb=\(dnsDirectFallbacks),to=\(dnsDirectTimeouts)) dnsProxy=\(dnsProxyQueries)(to=\(dnsProxyTimeouts))"
        }

        var totalAnomalies: UInt64 {
            wgHandshakeFailures + wgDecryptErrors + udpIOErrors + dnsDirectFallbacks + dnsDirectTimeouts
                + dnsProxyTimeouts + tcpPoolDrops + udpNatDrops + socks5Errors
        }

        var summaryString: String {
            var parts: [String] = []
            if wgHandshakeFailures > 0 { parts.append("wg_encap_err=\(wgHandshakeFailures)") }
            if wgDecryptErrors > 0 { parts.append("wg_decap_err=\(wgDecryptErrors)") }
            if udpIOErrors > 0 { parts.append("udp_err=\(udpIOErrors)") }
            if dnsDirectFallbacks > 0 { parts.append("dns_fb=\(dnsDirectFallbacks)") }
            if dnsDirectTimeouts > 0 { parts.append("dns_direct_to=\(dnsDirectTimeouts)") }
            if dnsProxyTimeouts > 0 { parts.append("dns_proxy_to=\(dnsProxyTimeouts)") }
            if tcpPoolDrops > 0 { parts.append("tcp_drop=\(tcpPoolDrops)") }
            if udpNatDrops > 0 { parts.append("udp_drop=\(udpNatDrops)") }
            if socks5Errors > 0 { parts.append("socks5_err=\(socks5Errors)") }
            return parts.isEmpty ? "none" : parts.joined(separator: " ")
        }
    }

    func errorStats() -> EngineErrorStats {
        lock.lock()
        let eng = engine
        lock.unlock()
        guard let eng else { return .zero }
        var st = DSVPNV4Stats()
        dsvpn_v4_get_stats(eng, &st)
        let rxAge = (st.rx_packets > 0 && st.uptime_ms >= st.last_rx_uptime_ms)
            ? (st.uptime_ms - st.last_rx_uptime_ms)
            : st.uptime_ms
        return EngineErrorStats(
            wgHandshakeFailures: st.wg_handshake_failures,
            wgDecryptErrors: st.wg_decrypt_errors,
            udpIOErrors: st.udp_io_errors,
            dnsDirectFallbacks: st.dns_direct_fallbacks,
            dnsDirectTimeouts: st.dns_direct_timeouts,
            dnsProxyTimeouts: st.dns_proxy_timeouts,
            tcpPoolDrops: st.tcp_pool_drops,
            udpNatDrops: st.udp_nat_drops,
            socks5Errors: st.socks5_errors,
            dnsDirectQueries: st.dns_direct_queries,
            dnsProxyQueries: st.dns_proxy_queries,
            uptimeMs: st.uptime_ms,
            lastRxAgeMs: rxAge
        )
    }

    func snapshot() -> TrafficSnapshot {
        lock.lock()
        let eng = engine
        lock.unlock()
        guard let eng else {
            return TrafficSnapshot(packetsFromSystem: 0, packetsToSystem: 0, rxBytes: 0, txBytes: 0)
        }
        var st = DSVPNV4Stats()
        dsvpn_v4_get_stats(eng, &st)
        return TrafficSnapshot(
            packetsFromSystem: st.packets_from_system,
            packetsToSystem: st.packets_to_system,
            rxBytes: st.rx_bytes,
            txBytes: st.tx_bytes
        )
    }

    func healthSnapshot() -> HealthSnapshot {
        lock.lock()
        let eng = engine
        lock.unlock()
        guard let eng else {
            return HealthSnapshot(txPackets: 0, rxPackets: 0, isRecentlyActive: false)
        }
        var st = DSVPNV4Stats()
        dsvpn_v4_get_stats(eng, &st)
        let now = ProcessInfo.processInfo.systemUptime
        lock.lock()
        if st.rx_packets > lastRxPacketsObserved {
            lastRxPacketsObserved = st.rx_packets
            lastRxActivityUptime = now
        }
        let active = (now - lastRxActivityUptime) < 12.0
        lock.unlock()
        return HealthSnapshot(txPackets: st.tx_packets, rxPackets: st.rx_packets, isRecentlyActive: active)
    }

    func routingLogVersion() -> UInt64 {
        lock.lock()
        let eng = engine
        lock.unlock()
        guard let eng else { return 0 }
        var st = DSVPNV4Stats()
        dsvpn_v4_get_stats(eng, &st)
        return st.routing_log_version
    }

    func routingLogSnapshot() -> SplitRuleLogSnapshot {
        lock.lock()
        let eng = engine
        lock.unlock()
        guard let eng else { return .empty }
        var buf = [UInt8](repeating: 0, count: 64 * 1024)
        let n = buf.withUnsafeMutableBufferPointer { ptr in
            dsvpn_v4_copy_routing_logs(eng, ptr.baseAddress, ptr.count)
        }
        guard n > 0 else { return .empty }
        guard let items = try? JSONDecoder().decode([RustLogItem].self, from: Data(buf.prefix(n))) else {
            return .empty
        }
        var proxyCount = 0
        var directCount = 0
        var rejectCount = 0
        var entries: [SplitRuleLogEntry] = []
        entries.reserveCapacity(items.count)
        for (idx, item) in items.enumerated().reversed() {
            let act: RuleAction = item.action == "direct" ? .direct : (item.action == "reject" ? .reject : .proxy)
            switch act {
            case .proxy: proxyCount += 1
            case .direct: directCount += 1
            case .reject: rejectCount += 1
            }
            entries.append(SplitRuleLogEntry(
                id: UInt64(idx + 1),
                timestamp: item.timestamp,
                proto: "DNS",
                host: item.host,
                port: 53,
                resolvedIP: "",
                action: act,
                ruleDetail: item.match_type,
                rxBytes: 0,
                txBytes: 0,
                note: ""
            ))
        }
        return SplitRuleLogSnapshot(
            entries: entries,
            proxyCount: proxyCount,
            directCount: directCount,
            rejectCount: rejectCount,
            totalCount: entries.count
        )
    }

    func clearRoutingLogs() {
        lock.lock()
        let eng = engine
        lock.unlock()
        if let eng {
            dsvpn_v4_clear_routing_logs(eng)
        }
    }

    struct EngineErrorLogEntry: Decodable, Sendable {
        let timestamp: Double
        let category: String
        let detail: String
    }

    func drainErrorLogs() -> [EngineErrorLogEntry] {
        lock.lock()
        let eng = engine
        lock.unlock()
        guard let eng else { return [] }
        var buf = [UInt8](repeating: 0, count: 16 * 1024)
        let n = buf.withUnsafeMutableBufferPointer { ptr in
            dsvpn_v4_copy_error_logs(eng, ptr.baseAddress, ptr.count)
        }
        guard n > 0 else { return [] }
        dsvpn_v4_clear_error_logs(eng)
        return (try? JSONDecoder().decode([EngineErrorLogEntry].self, from: Data(buf.prefix(n)))) ?? []
    }

    func directRouteVersion() -> UInt64 {
        lock.lock()
        let eng = engine
        lock.unlock()
        guard let eng else { return 0 }
        var st = DSVPNV4Stats()
        dsvpn_v4_get_stats(eng, &st)
        return st.direct_route_version
    }

    func directRouteIPs() -> [IPv4CIDR] {
        lock.lock()
        let eng = engine
        lock.unlock()
        guard let eng else { return [] }
        var rawIPs = [UInt32](repeating: 0, count: 512)
        let count = rawIPs.withUnsafeMutableBufferPointer { ptr in
            dsvpn_v4_copy_direct_ips(eng, ptr.baseAddress, ptr.count)
        }
        return rawIPs.prefix(count).map { IPv4CIDR(network: $0, prefix: 32) }
    }

    fileprivate func writePacketToFlow(_ pkt: Data, proto: NSNumber) {
        writeLock.lock()
        if pendingWritePackets.count >= 2048 {
            pendingWritePackets.removeFirst(512)
            pendingWriteProtos.removeFirst(512)
        }
        pendingWritePackets.append(pkt)
        pendingWriteProtos.append(proto)
        let shouldSchedule = !writeFlushScheduled
        if shouldSchedule {
            writeFlushScheduled = true
        }
        writeLock.unlock()

        if shouldSchedule {
            tunWriteQueue.async { [weak self] in
                self?.flushWriteQueue()
            }
        }
    }

    private func flushWriteQueue() {
        while true {
            writeLock.lock()
            if pendingWritePackets.isEmpty {
                writeFlushScheduled = false
                writeLock.unlock()
                return
            }
            let batchCount = min(64, pendingWritePackets.count)
            let pkts = Array(pendingWritePackets.prefix(batchCount))
            let protos = Array(pendingWriteProtos.prefix(batchCount))
            pendingWritePackets.removeFirst(batchCount)
            pendingWriteProtos.removeFirst(batchCount)
            writeLock.unlock()

            provider?.packetFlow.writePackets(pkts, withProtocols: protos)
        }
    }

    private func startReadingPacketFlow() {
        guard let provider else { return }
        provider.packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            self.lock.lock()
            let isRunning = self.running
            let eng = self.engine
            let inTransition = self.policyTransition
            self.lock.unlock()
            guard isRunning, let eng else { return }

            if !inTransition {
                for pkt in packets where !pkt.isEmpty {
                    pkt.withUnsafeBytes { raw in
                        if let base = raw.bindMemory(to: UInt8.self).baseAddress {
                            _ = dsvpn_v4_ingest_packet(eng, base, pkt.count)
                        }
                    }
                }
            }
            self.startReadingPacketFlow()
        }
    }

    private func currentInterfaceIndex(isExpensive: Bool? = nil) -> UInt32 {
        lock.lock()
        let wifiIdx = cachedWifiIfIndex
        let cellIdx = cachedCellularIfIndex
        let otherIdx = cachedOtherIfIndex
        let activeIdx = monitorActiveIfIndex
        lock.unlock()
        let expensive = isExpensive ?? provider?.defaultPath?.isExpensive
        if expensive == true {
            if cellIdx > 0 { return cellIdx }
            let pdp = if_nametoindex("pdp_ip0")
            if pdp > 0 { return pdp }
            if activeIdx > 0 && activeIdx != wifiIdx { return activeIdx }
            return 0
        }
        if expensive == false {
            if activeIdx > 0 && activeIdx != cellIdx { return activeIdx }
            if wifiIdx > 0 { return wifiIdx }
            if otherIdx > 0 { return otherIdx }
            let en0 = if_nametoindex("en0")
            if en0 > 0 { return en0 }
            return 0
        }
        if activeIdx > 0 { return activeIdx }
        if wifiIdx > 0 { return wifiIdx }
        if cellIdx > 0 { return cellIdx }
        return otherIdx
    }

    private func buildConfigJSON(endpoint: WARPEndpoint, account: WARPAccount) throws -> String {
        lock.lock()
        let mtu = currentMTU
        let prefs = preferences
        let isGlobal = isGlobalMode
        let finalAct = finalActionCode
        lock.unlock()

        let r0: UInt8 = account.reserved.count > 0 ? account.reserved[0] : 0
        let r1: UInt8 = account.reserved.count > 1 ? account.reserved[1] : 0
        let r2: UInt8 = account.reserved.count > 2 ? account.reserved[2] : 0
        let idxPath = isGlobal ? nil : (try? SplitRuleStore.shared.indexURL().path)
        let customIPs = prefs.customDNSIPs()
        let allowedDNS = customIPs.isEmpty ? ["1.1.1.1", "1.0.0.1"] : customIPs

        let cfg = RustEngineConfigJSON(
            private_key_b64: account.privateKey,
            peer_public_key_b64: account.peerPublicKey,
            reserved: [r0, r1, r2],
            endpoint_host: endpoint.transportEndpoint.host,
            endpoint_port: UInt16(endpoint.transportEndpoint.port),
            is_awg: endpoint.kind == .awg,
            warp_ipv4: account.ipv4,
            warp_ipv6: account.ipv6,
            mtu: mtu,
            is_global_mode: isGlobal,
            final_action: finalAct,
            use_ipv6_fakeip: prefs.addressFamily == .ipv6,
            block_external_dns: prefs.privacyMode != .off,
            allowed_dns_ipv4s: allowedDNS,
            direct_dns_servers: ["223.5.5.5", "119.29.29.29"],
            idx_path: idxPath,
            if_index: currentInterfaceIndex(),
            socks5_host: nil,
            socks5_port: 0,
            socks5_user: nil,
            socks5_pass: nil,
            primary_slot_kind: "warp",
            primary_anytls: nil,
            outbound_slots: GLaDOSSubscriptionStore().buildRustOutboundSlots()
        )
        let data = try JSONEncoder().encode(cfg)
        guard let str = String(data: data, encoding: .utf8) else {
            throw WARPError.message("配置编码失败。")
        }
        return str
    }

    private func buildAnyTLSConfigJSON(node: AnyTLSNode) throws -> String {
        lock.lock()
        let mtu = currentMTU
        let prefs = preferences
        let isGlobal = isGlobalMode
        let finalAct = finalActionCode
        lock.unlock()

        let idxPath = isGlobal ? nil : (try? SplitRuleStore.shared.indexURL().path)
        let customIPs = prefs.customDNSIPs()
        let allowedDNS = customIPs.isEmpty ? ["1.1.1.1", "1.0.0.1"] : customIPs

        let primarySlot = RustOutboundSlotConfig(
            slot: 0,
            id: node.id,
            label: node.tag,
            kind: "anytls",
            server: node.server,
            port: UInt16(clamping: node.port),
            password: node.password,
            sni: node.sni,
            alpn: node.alpn,
            insecure: node.insecure,
            udp: node.udp,
            idleCheckSecs: UInt64(max(1, node.keepaliveCheckIntervalSeconds)),
            idleTimeoutSecs: UInt64(max(1, node.keepaliveTimeoutSeconds)),
            minIdleSession: UInt32(max(0, node.minIdleSession))
        )

        let cfg = RustEngineConfigJSON(
            private_key_b64: "",
            peer_public_key_b64: "",
            reserved: [0, 0, 0],
            endpoint_host: "127.0.0.1",
            endpoint_port: 0,
            is_awg: false,
            warp_ipv4: "172.16.0.2",
            warp_ipv6: "fd00::2",
            mtu: mtu,
            is_global_mode: isGlobal,
            final_action: finalAct,
            use_ipv6_fakeip: prefs.addressFamily == .ipv6,
            block_external_dns: prefs.privacyMode != .off,
            allowed_dns_ipv4s: allowedDNS,
            direct_dns_servers: ["223.5.5.5", "119.29.29.29"],
            idx_path: idxPath,
            if_index: currentInterfaceIndex(),
            socks5_host: nil,
            socks5_port: 0,
            socks5_user: nil,
            socks5_pass: nil,
            primary_slot_kind: "anytls",
            primary_anytls: primarySlot,
            outbound_slots: GLaDOSSubscriptionStore().buildRustOutboundSlots()
        )
        let data = try JSONEncoder().encode(cfg)
        guard let str = String(data: data, encoding: .utf8) else {
            throw WARPError.message("配置编码失败。")
        }
        return str
    }
}

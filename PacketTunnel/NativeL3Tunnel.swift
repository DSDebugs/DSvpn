import Darwin
import DSVPNL3
import Foundation
import NetworkExtension
import os

/// Pure L3 WireGuard / AmneziaWG tunnel powered by Rust BoringTun + Apple NWUDPSession.
/// Bypasses Go and gVisor completely so PacketTunnel RSS stays ~3-15 MiB even under sustained 500MB+ downloads.
final class NativeL3Tunnel: @unchecked Sendable {
    struct TrafficSnapshot: Equatable {
        let rxBytes: UInt64
        let txBytes: UInt64
        let packetsFromSystem: UInt64
        let packetsToSystem: UInt64
    }

    private struct RXQueueState {
        var batches: [[Data]] = []
        var scheduled = false
    }

    private weak var provider: NEPacketTunnelProvider?
    private let queue = DispatchQueue(label: "com.DSVPN.l3.engine", qos: .userInitiated)
    private let statsLock = OSAllocatedUnfairLock(initialState: (rx: UInt64(0), tx: UInt64(0), pIn: UInt64(0), pOut: UInt64(0)))

    private var handle: OpaquePointer?
    private var udpSession: NWUDPSession?
    private var timer: DispatchSourceTimer?
    private var running = false
    private var readingFromFlow = false
    private var currentKind: WARPProtocol = .wg
    private var currentEndpoint: WARPEndpoint?
    private var currentAccount: WARPAccount?
    private var sessionStateObs: NSKeyValueObservation?
    private var betterPathObs: NSKeyValueObservation?
    private var lastReconnectUptime: TimeInterval = 0
    private var consecutiveWriteErrors = 0
    private var sentReadyHandshake = false
    private var scratchOut = [UInt8](repeating: 0, count: 4096)
    private var directDNSSession: NWUDPSession?
    private var pendingDirectDNS: [UInt16: (request: Data, ihl: Int, qname: String, sentAt: TimeInterval)] = [:]
    // Scheme B: user-space UDP NAT for domestic non-DNS UDP (QUIC/gaming/STUN).
    // All accesses happen on `queue`, so no extra lock is required.
    private var directUDPSessions: [String: NWUDPSession] = [:]   // key: "srcIP:srcPort:dstIP:dstPort"
    private var directUDPMeta: [String: (request: Data, ihl: Int, lastActive: TimeInterval)] = [:]
    private let filterLock = OSAllocatedUnfairLock<L3PacketFilterRuntime?>(initialState: nil)
    private let hadWriteErrors = OSAllocatedUnfairLock<Bool>(initialState: false)
    private let rxQueueLock = OSAllocatedUnfairLock<RXQueueState>(initialState: RXQueueState())
    private let inFlightWrites = OSAllocatedUnfairLock<Int>(initialState: 0)

    private static let writeErrorReconnectThreshold = 5
    private static let maxPendingRXBatches = 16
    private static let maxRXBatchesPerSlice = 2
    private static let maxInFlightWrites = 32
    private static let protoV4 = NSNumber(value: AF_INET)
    private static let protoV6 = NSNumber(value: AF_INET6)
    private static let maxDirectUDPFlows = 128
    private static let directUDPIdleTimeout: TimeInterval = 60

    // Matches WARPConfiguration.awgOptions: jc=6, jmin=10, jmax=50, i1=<r 2><b 0x8580...>
    private static let awgI1Suffix: [UInt8] = [
        0x85, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x06, 0x69, 0x63, 0x6c, 0x6f, 0x75,
        0x64, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01,
        0x00, 0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
        0x00, 0x00, 0x10, 0x5a, 0x00, 0x04, 0x4d, 0x58,
        0x37, 0x37
    ]

    init(provider: NEPacketTunnelProvider) {
        self.provider = provider
    }

    deinit {
        stop()
    }

    func start(endpoint: WARPEndpoint, account: WARPAccount) throws {
        guard endpoint.kind == .wg || endpoint.kind == .awg else {
            throw WARPError.message("原生 L3 引擎仅支持 WireGuard 与 AmneziaWG。")
        }
        let handle = try makeHandle(account: account)
        let session = try makeUDPSession(endpoint: endpoint)
        queue.sync {
            self.teardownLocked()
            self.handle = handle
            self.currentKind = endpoint.kind
            self.currentEndpoint = endpoint
            self.currentAccount = account
            self.udpSession = session
            self.consecutiveWriteErrors = 0
            self.sentReadyHandshake = false
            self.running = true
            self.attachSessionObserversLocked(session)
            self.attachUDPReadHandler(session)
            self.startTimerLocked()
            if session.state == .ready {
                self.sentReadyHandshake = true
                self.sendForceHandshakeLocked()
            }
            self.startFlowReadLoopLocked()
        }
    }

    func switchEndpoint(to endpoint: WARPEndpoint, account: WARPAccount) throws {
        guard endpoint.kind == .wg || endpoint.kind == .awg else {
            throw WARPError.message("原生 L3 引擎仅支持 WireGuard 与 AmneziaWG。")
        }
        let nextHandle = try makeHandle(account: account)
        let nextSession = try makeUDPSession(endpoint: endpoint)
        queue.sync {
            self.sessionStateObs?.invalidate(); self.sessionStateObs = nil
            self.betterPathObs?.invalidate(); self.betterPathObs = nil
            self.resetFlowBuffersLocked()
            if let old = self.handle {
                dsvpn_l3_free(old)
                self.handle = nil
            }
            if let oldSession = self.udpSession {
                oldSession.setReadHandler({ _, _ in }, maxDatagrams: 0)
                oldSession.cancel()
                self.udpSession = nil
            }
            self.handle = nextHandle
            self.currentKind = endpoint.kind
            self.currentEndpoint = endpoint
            self.currentAccount = account
            self.udpSession = nextSession
            self.consecutiveWriteErrors = 0
            self.sentReadyHandshake = false
            self.running = true
            self.attachSessionObserversLocked(nextSession)
            self.attachUDPReadHandler(nextSession)
            if nextSession.state == .ready {
                self.sentReadyHandshake = true
                self.sendForceHandshakeLocked()
            }
            self.startFlowReadLoopLocked()
        }
    }

    func makeFilter(_ policy: ProviderRoutingPolicy) -> L3PacketFilterRuntime {
        switch policy {
        case .global: return L3PacketFilterRuntime(compiled: .globalPassThrough(), isGlobalMode: true)
        case .split(let index): return L3PacketFilterRuntime(index: index)
        }
    }

    // Drain packet batches on their own queue before changing generation. Do not inherit
    // DNS answers, policy decisions or outstanding direct sockets from the old ruleset.
    func installFilter(_ filter: L3PacketFilterRuntime) {
        queue.sync {
            resetDirectDNSSessionLocked()
            resetDirectUDPFlowsLocked()
            filterLock.withLock { $0 = filter }
        }
    }

    func currentFilter() -> L3PacketFilterRuntime? { filterLock.withLock { $0 } }

    func directRouteIPs() -> [IPv4CIDR] { filterLock.withLock { $0 }?.currentDirectIPv4s() ?? [] }
    func directRouteVersion() -> UInt64 { filterLock.withLock { $0 }?.directIPVersionValue() ?? 0 }

    private var policyTransition = false
    func setPolicyTransition(_ active: Bool) {
        queue.sync {
            policyTransition = active
            if active { resetDirectDNSSessionLocked(); resetDirectUDPFlowsLocked() }
        }
    }

    func routingLogVersion() -> UInt64 {
        filterLock.withLock { $0 }?.currentLogVersion() ?? 0
    }

    func routingLogSnapshot() -> SplitRuleLogSnapshot {
        filterLock.withLock { $0 }?.snapshotLogs() ?? .empty
    }

    func clearRoutingLogs() {
        filterLock.withLock { $0 }?.clearLogs()
    }


    /// Rebuilds the underlying NWUDPSession and BoringTun session after device sleep/wake or network path changes.
    func reconnectForWake(reason: String = "wake") {
        queue.async { [weak self] in
            self?.reconnectUDPLocked(reason: reason)
        }
    }

    private func resetFlowBuffersLocked() {
        rxQueueLock.withLock {
            $0.batches.removeAll(keepingCapacity: true)
            $0.scheduled = false
        }
        inFlightWrites.withLock { $0 = 0 }
    }

    private func attachSessionObserversLocked(_ session: NWUDPSession) {
        sessionStateObs?.invalidate()
        betterPathObs?.invalidate()
        betterPathObs = session.observe(\.hasBetterPath, options: [.new]) { [weak self] observed, _ in
            guard observed.hasBetterPath else { return }
            self?.queue.async {
                guard let self, self.running, self.udpSession === observed else { return }
                self.reconnectUDPLocked(reason: "betterPath")
            }
        }
        sessionStateObs = session.observe(\.state, options: [.new]) { [weak self] observed, _ in
            let state = observed.state
            guard state == .ready || state == .failed || state == .cancelled else { return }
            self?.queue.async {
                guard let self, self.running, self.udpSession === observed else { return }
                if state == .ready {
                    guard !self.sentReadyHandshake else { return }
                    self.sentReadyHandshake = true
                    self.sendForceHandshakeLocked()
                } else {
                    self.reconnectUDPLocked(reason: "sessionState-\(state.rawValue)")
                }
            }
        }
    }

    private func reconnectUDPLocked(reason: String) {
        guard running, let endpoint = currentEndpoint, let account = currentAccount else { return }
        let now = ProcessInfo.processInfo.systemUptime
        let minGap: TimeInterval = (reason == "wake" || reason == "ipc-wake") ? 0.5 : 1.5
        guard now - lastReconnectUptime >= minGap else { return }
        lastReconnectUptime = now

        guard let nextHandle = try? makeHandle(account: account),
              let nextSession = try? makeUDPSession(endpoint: endpoint) else { return }

        sessionStateObs?.invalidate(); sessionStateObs = nil
        betterPathObs?.invalidate(); betterPathObs = nil
        resetFlowBuffersLocked()
        if let old = handle {
            dsvpn_l3_free(old)
            handle = nil
        }
        if let oldSession = udpSession {
            oldSession.setReadHandler({ _, _ in }, maxDatagrams: 0)
            oldSession.cancel()
            udpSession = nil
        }
        resetDirectDNSSessionLocked()
        resetDirectUDPFlowsLocked()
        handle = nextHandle
        udpSession = nextSession
        consecutiveWriteErrors = 0
        sentReadyHandshake = false
        attachSessionObserversLocked(nextSession)
        attachUDPReadHandler(nextSession)
        if nextSession.state == .ready {
            sentReadyHandshake = true
            sendForceHandshakeLocked()
        }
        startFlowReadLoopLocked()
        Diagnostics.record("native L3 reconnected reason=\(reason) endpoint=\(endpoint.id)", process: "tunnel")
    }

    func stop() {
        queue.sync {
            self.running = false
            self.teardownLocked()
        }
    }

    func snapshot() -> TrafficSnapshot {
        statsLock.withLock {
            TrafficSnapshot(rxBytes: $0.rx, txBytes: $0.tx, packetsFromSystem: $0.pIn, packetsToSystem: $0.pOut)
        }
    }

    // MARK: - Construction

    private func makeHandle(account: WARPAccount) throws -> OpaquePointer {
        guard let privData = Data(base64Encoded: account.privateKey), privData.count == 32,
              let pubData = Data(base64Encoded: account.peerPublicKey), pubData.count == 32 else {
            throw WARPError.message("WireGuard 密钥长度无效。")
        }
        let r0: UInt8 = account.reserved.count == 3 ? account.reserved[0] : 0
        let r1: UInt8 = account.reserved.count == 3 ? account.reserved[1] : 0
        let r2: UInt8 = account.reserved.count == 3 ? account.reserved[2] : 0
        let index = UInt32.random(in: 1...0x00FF_FFFF)
        let ptr: OpaquePointer? = privData.withUnsafeBytes { privBuf in
            pubData.withUnsafeBytes { pubBuf in
                guard let privBase = privBuf.bindMemory(to: UInt8.self).baseAddress,
                      let pubBase = pubBuf.bindMemory(to: UInt8.self).baseAddress else { return nil }
                return dsvpn_l3_new(privBase, pubBase, 25, index, r0, r1, r2)
            }
        }
        guard let ptr else { throw WARPError.message("无法初始化 BoringTun 加密实例。") }
        return ptr
    }

    private func makeUDPSession(endpoint: WARPEndpoint) throws -> NWUDPSession {
        guard let provider else { throw WARPError.message("隧道提供者已释放。") }
        let remote = NWHostEndpoint(hostname: endpoint.host, port: String(endpoint.port))
        return provider.createUDPSession(to: remote, from: nil)
    }

    // MARK: - Lifecycle (queue-confined)

    private func teardownLocked() {
        sessionStateObs?.invalidate(); sessionStateObs = nil
        betterPathObs?.invalidate(); betterPathObs = nil
        resetFlowBuffersLocked()
        consecutiveWriteErrors = 0
        sentReadyHandshake = false
        timer?.cancel()
        timer = nil
        if let session = udpSession {
            session.setReadHandler({ _, _ in }, maxDatagrams: 0)
            session.cancel()
            udpSession = nil
        }
        resetDirectDNSSessionLocked()
        resetDirectUDPFlowsLocked()
        if let h = handle {
            dsvpn_l3_free(h)
            handle = nil
        }
    }

    private func startTimerLocked() {
        timer?.cancel()
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + .milliseconds(250), repeating: .milliseconds(250), leeway: .milliseconds(50))
        t.setEventHandler { [weak self] in
            autoreleasepool {
                guard let self, self.running, let handle = self.handle, let session = self.udpSession else { return }
                let cap = self.scratchOut.count
                var controlPackets: [Data] = []
                for _ in 0..<8 {
                    let res = self.scratchOut.withUnsafeMutableBufferPointer { buf in
                        dsvpn_l3_tick(handle, buf.baseAddress, cap)
                    }
                    if res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 {
                        controlPackets.append(Data(self.scratchOut.prefix(res.len)))
                    } else {
                        break
                    }
                }
                if !controlPackets.isEmpty {
                    self.sendNetworkDatagrams(controlPackets, via: session)
                }
                if !self.pendingDirectDNS.isEmpty {
                    self.flushExpiredDirectDNSLocked(handle: handle, session: session)
                }
                self.flushExpiredDirectUDPFlowsLocked()
            }
        }
        t.resume()
        timer = t
    }

    private func sendForceHandshakeLocked() {
        guard running, let handle, let session = udpSession else { return }
        let cap = scratchOut.count
        let res = scratchOut.withUnsafeMutableBufferPointer { buf in
            dsvpn_l3_force_handshake(handle, buf.baseAddress, cap)
        }
        if res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 {
            let datagram = Data(scratchOut.prefix(res.len))
            sendNetworkDatagrams([datagram], via: session)
        }
    }

    // MARK: - Outbound: NEPacketTunnelFlow -> BoringTun -> NWUDPSession

    private func startFlowReadLoopLocked() {
        guard running, !readingFromFlow, let provider else { return }
        readingFromFlow = true
        provider.packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            self.queue.async {
                autoreleasepool {
                    self.readingFromFlow = false
                    guard self.running, let handle = self.handle, let session = self.udpSession else { return }
                    if self.policyTransition {
                        self.startFlowReadLoopLocked()
                        return
                    }
                    var outgoing: [Data] = []
                    outgoing.reserveCapacity(packets.count)
                    var localReplies: [Data] = []
                    var localProtocols: [NSNumber] = []
                    var txBytes: UInt64 = 0
                    let cap = self.scratchOut.count
                    let filter = self.filterLock.withLock { $0 }

                    for packet in packets {
                        guard !packet.isEmpty else { continue }
                        if let filter {
                            switch filter.evaluateOutbound(packet) {
                            case .allow:
                                break
                            case .drop:
                                continue
                            case .localReply(let reply, let af):
                                localReplies.append(reply)
                                localProtocols.append(af == AF_INET6 ? Self.protoV6 : Self.protoV4)
                                continue
                            case .directDNS(let qname, let origPacket, let ihl):
                                self.forwardDirectDNSLocked(qname: qname, packet: origPacket, ihl: ihl)
                                continue
                            case .directUDP(let targetIP, let targetPort, let origPacket, let ihl):
                                self.forwardDirectUDPLocked(targetIP: targetIP, targetPort: targetPort, packet: origPacket, ihl: ihl)
                                continue
                            }
                        }
                        txBytes &+= UInt64(packet.count)
                        let res = packet.withUnsafeBytes { srcBuf -> DSVPNL3Result in
                            guard let srcBase = srcBuf.bindMemory(to: UInt8.self).baseAddress else {
                                return DSVPNL3Result(action: DSVPN_L3_ERR, len: 0)
                            }
                            return self.scratchOut.withUnsafeMutableBufferPointer { dstBuf in
                                dsvpn_l3_encapsulate(handle, srcBase, packet.count, dstBuf.baseAddress, cap)
                            }
                        }
                        if res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 {
                            outgoing.append(Data(self.scratchOut.prefix(res.len)))
                        }
                    }

                    if !localReplies.isEmpty, let provider = self.provider {
                        provider.packetFlow.writePackets(localReplies, withProtocols: localProtocols)
                    }
                    if txBytes > 0 {
                        let pktCount = UInt64(packets.count)
                        self.statsLock.withLock {
                            $0.tx &+= txBytes
                            $0.pIn &+= pktCount
                        }
                    }
                    if !outgoing.isEmpty {
                        self.sendNetworkDatagrams(outgoing, via: session)
                    }
                    self.startFlowReadLoopLocked()
                }
            }
        }
    }

    // MARK: - Inbound: NWUDPSession -> Non-blocking Bounded Buffer -> BoringTun -> NEPacketTunnelFlow

    private func attachUDPReadHandler(_ session: NWUDPSession) {
        session.setReadHandler({ [weak self] datagrams, error in
            guard let self else { return }
            if let error {
                Diagnostics.record("native L3 UDP read error: \(error.localizedDescription)", process: "tunnel")
                return
            }
            guard let datagrams, !datagrams.isEmpty else { return }

            // Non-blocking bounded enqueue: never blocks Network.framework's callback thread (zero AB-BA deadlock),
            // caps RX memory under ~1.3 MB, and lets TCP congestion control pace naturally via tail-drop.
            let shouldSchedule: Bool = self.rxQueueLock.withLock { st in
                if st.batches.count >= Self.maxPendingRXBatches {
                    return false
                }
                st.batches.append(datagrams)
                if st.scheduled { return false }
                st.scheduled = true
                return true
            }
            if shouldSchedule {
                self.queue.async { [weak self] in
                    self?.drainRXSliceLocked(for: session)
                }
            }
        }, maxDatagrams: 64)
    }

    /// Processes at most `maxRXBatchesPerSlice` RX batches per turn then yields `self.queue` so
    /// outbound TCP ACKs and WireGuard 120s rekey timer ticks can never be starved by heavy downloads.
    private func drainRXSliceLocked(for session: NWUDPSession) {
        var hasMore = false
        autoreleasepool {
            guard self.running, self.udpSession === session, let handle = self.handle, let provider = self.provider else {
                self.rxQueueLock.withLock {
                    $0.batches.removeAll(keepingCapacity: true)
                    $0.scheduled = false
                }
                return
            }

            let slice: [[Data]] = self.rxQueueLock.withLock { st in
                let take = min(Self.maxRXBatchesPerSlice, st.batches.count)
                guard take > 0 else {
                    st.scheduled = false
                    return []
                }
                let extracted = Array(st.batches.prefix(take))
                st.batches.removeFirst(take)
                if st.batches.isEmpty {
                    st.scheduled = false
                    hasMore = false
                } else {
                    hasMore = true
                }
                return extracted
            }
            guard !slice.isEmpty, !self.policyTransition else { return }

            let totalDatagrams = slice.reduce(0) { $0 + $1.count }
            var toTunnelPackets: [Data] = []
            var toTunnelProtocols: [NSNumber] = []
            var toNetwork: [Data] = []
            var rxBytes: UInt64 = 0
            toTunnelPackets.reserveCapacity(totalDatagrams)
            toTunnelProtocols.reserveCapacity(totalDatagrams)
            let cap = self.scratchOut.count
            // Hoist filterLock once per slice (64x fewer lock acquisitions under sustained download).
            let filter = self.filterLock.withLock { $0 }

            for batch in slice {
                for datagram in batch {
                    guard !datagram.isEmpty else { continue }
                    var res = datagram.withUnsafeBytes { srcBuf -> DSVPNL3Result in
                        guard let srcBase = srcBuf.bindMemory(to: UInt8.self).baseAddress else {
                            return DSVPNL3Result(action: DSVPN_L3_ERR, len: 0)
                        }
                        return self.scratchOut.withUnsafeMutableBufferPointer { dstBuf in
                            dsvpn_l3_decapsulate(handle, srcBase, datagram.count, dstBuf.baseAddress, cap)
                        }
                    }

                    var drainGuard = 0
                    while drainGuard < 64 {
                        drainGuard += 1
                        switch res.action {
                        case DSVPN_L3_WRITE_TO_TUNNEL_V4:
                            if res.len > 0 {
                                let pkt = Data(self.scratchOut.prefix(res.len))
                                filter?.observeInbound(pkt)
                                toTunnelPackets.append(pkt)
                                toTunnelProtocols.append(Self.protoV4)
                                rxBytes &+= UInt64(res.len)
                            }
                            drainGuard = 64
                        case DSVPN_L3_WRITE_TO_TUNNEL_V6:
                            if res.len > 0 {
                                toTunnelPackets.append(Data(self.scratchOut.prefix(res.len)))
                                toTunnelProtocols.append(Self.protoV6)
                                rxBytes &+= UInt64(res.len)
                            }
                            drainGuard = 64
                        case DSVPN_L3_WRITE_TO_NETWORK:
                            if res.len > 0 {
                                toNetwork.append(Data(self.scratchOut.prefix(res.len)))
                            }
                            // Drain any additional queued packets after handshake response.
                            res = self.scratchOut.withUnsafeMutableBufferPointer { dstBuf in
                                dsvpn_l3_decapsulate(handle, nil, 0, dstBuf.baseAddress, cap)
                            }
                        default:
                            drainGuard = 64
                        }
                    }
                }
            }

            if !toNetwork.isEmpty {
                self.sendNetworkDatagrams(toNetwork, via: session)
            }
            if !toTunnelPackets.isEmpty {
                let pktCount = UInt64(toTunnelPackets.count)
                self.statsLock.withLock {
                    $0.rx &+= rxBytes
                    $0.pOut &+= pktCount
                }
                provider.packetFlow.writePackets(toTunnelPackets, withProtocols: toTunnelProtocols)
            }
        }

        if hasMore {
            self.queue.async { [weak self] in
                self?.drainRXSliceLocked(for: session)
            }
        }
    }

    // MARK: - AmneziaWG Handshake Obfuscation & UDP Send

    private func sendNetworkDatagrams(_ datagrams: [Data], via session: NWUDPSession) {
        // Always allow WireGuard control packets (Handshake Initiation=1, Response=2, Cookie=3) through,
        // and apply an in-flight write cap only to pure bulk data batches to prevent unbounded completion closures.
        let containsControl = datagrams.contains { pkt in
            guard let first = pkt.first else { return false }
            return first == 1 || first == 2 || first == 3
        }
        let allowed: Bool = inFlightWrites.withLock { count in
            if !containsControl && count >= Self.maxInFlightWrites {
                return false
            }
            count += 1
            return true
        }
        guard allowed else { return }

        let payload: [Data]
        if currentKind != .awg {
            payload = datagrams
        } else {
            var expanded: [Data] = []
            expanded.reserveCapacity(datagrams.count + 7)
            for pkt in datagrams {
                // WireGuard Handshake Initiation has message type 1 in byte 0.
                if pkt.first == 1 {
                    expanded.append(makeAWGI1Packet())
                    for _ in 0..<6 {
                        expanded.append(makeRandomJunkPacket(minLen: 10, maxLen: 50))
                    }
                }
                expanded.append(pkt)
            }
            payload = expanded
        }

        session.writeMultipleDatagrams(payload) { [weak self] error in
            guard let self else { return }
            self.inFlightWrites.withLock { count in
                if count > 0 { count -= 1 }
            }
            if let error {
                self.hadWriteErrors.withLock { $0 = true }
                self.queue.async {
                    guard self.running, self.udpSession === session else { return }
                    self.consecutiveWriteErrors += 1
                    if self.consecutiveWriteErrors >= Self.writeErrorReconnectThreshold {
                        let count = self.consecutiveWriteErrors
                        self.consecutiveWriteErrors = 0
                        self.hadWriteErrors.withLock { $0 = false }
                        Diagnostics.record("native L3 UDP write failed \(count)x: \(error.localizedDescription), reconnecting", process: "tunnel")
                        self.reconnectUDPLocked(reason: "udp-write-error")
                    }
                }
            } else if self.hadWriteErrors.withLock({ $0 }) {
                self.hadWriteErrors.withLock { $0 = false }
                self.queue.async {
                    guard self.running, self.udpSession === session else { return }
                    self.consecutiveWriteErrors = 0
                }
            }
        }
    }

    private func makeAWGI1Packet() -> Data {
        var bytes = [UInt8]()
        bytes.reserveCapacity(2 + Self.awgI1Suffix.count)
        bytes.append(UInt8.random(in: 0...255))
        bytes.append(UInt8.random(in: 0...255))
        bytes.append(contentsOf: Self.awgI1Suffix)
        return Data(bytes)
    }

    private func makeRandomJunkPacket(minLen: Int, maxLen: Int) -> Data {
        let len = Int.random(in: minLen...maxLen)
        var bytes = [UInt8](repeating: 0, count: len)
        for i in 0..<len {
            bytes[i] = UInt8.random(in: 0...255)
        }
        return Data(bytes)
    }

    // MARK: - Direct Domestic DNS Forwarder (223.5.5.5:53 with automatic WARP fallback)

    private func resetDirectDNSSessionLocked() {
        if let dns = directDNSSession {
            dns.setReadHandler({ _, _ in }, maxDatagrams: 0)
            dns.cancel()
            directDNSSession = nil
        }
        pendingDirectDNS.removeAll(keepingCapacity: true)
    }

    private func ensureDirectDNSSessionLocked() -> NWUDPSession? {
        if let existing = directDNSSession, existing.state != .failed && existing.state != .cancelled {
            return existing
        }
        guard let provider else { return nil }
        let remote = NWHostEndpoint(hostname: "223.5.5.5", port: "53")
        let dns = provider.createUDPSession(to: remote, from: nil)
        dns.setReadHandler({ [weak self] datagrams, error in
            guard let self, error == nil, let datagrams, !datagrams.isEmpty else { return }
            self.queue.async {
                autoreleasepool {
                    guard self.running, self.directDNSSession === dns, let provider = self.provider else { return }
                    var replies: [Data] = []
                    var protos: [NSNumber] = []
                    let filter = self.filterLock.withLock { $0 }
                    for dgram in datagrams {
                        guard dgram.count >= 12 else { continue }
                        let txID = (UInt16(dgram[0]) << 8) | UInt16(dgram[1])
                        guard let pending = self.pendingDirectDNS.removeValue(forKey: txID) else { continue }
                        if let reply = L3PacketFilterRuntime.wrapIPv4DNSResponse(request: pending.request, ihl: pending.ihl, dnsPayload: dgram) {
                            filter?.recordDirectDNSAnswer(qname: pending.qname, dnsPayload: dgram)
                            replies.append(reply)
                            protos.append(Self.protoV4)
                        }
                    }
                    if !replies.isEmpty {
                        provider.packetFlow.writePackets(replies, withProtocols: protos)
                    }
                }
            }
        }, maxDatagrams: 32)
        directDNSSession = dns
        return dns
    }

    private func forwardDirectDNSLocked(qname: String, packet: Data, ihl: Int) {
        let dnsOffset = ihl + 8
        guard packet.count >= dnsOffset + 12, let dns = ensureDirectDNSSessionLocked() else { return }
        let dnsPayload = Data(packet[dnsOffset...])
        let txID = (UInt16(dnsPayload[0]) << 8) | UInt16(dnsPayload[1])
        if pendingDirectDNS.count >= 64 {
            pendingDirectDNS.removeAll(keepingCapacity: true)
        }
        pendingDirectDNS[txID] = (packet, ihl, qname, ProcessInfo.processInfo.systemUptime)
        dns.writeDatagram(dnsPayload) { _ in }
    }

    private func flushExpiredDirectDNSLocked(handle: OpaquePointer, session: NWUDPSession) {
        let now = ProcessInfo.processInfo.systemUptime
        let expiredKeys = pendingDirectDNS.compactMap { (k, v) in (now - v.sentAt >= 1.2) ? k : nil }
        guard !expiredKeys.isEmpty else { return }
        var fallbackOut: [Data] = []
        let cap = scratchOut.count
        for k in expiredKeys {
            guard let item = pendingDirectDNS.removeValue(forKey: k) else { continue }
            let res = item.request.withUnsafeBytes { srcBuf -> DSVPNL3Result in
                guard let srcBase = srcBuf.bindMemory(to: UInt8.self).baseAddress else {
                    return DSVPNL3Result(action: DSVPN_L3_ERR, len: 0)
                }
                return scratchOut.withUnsafeMutableBufferPointer { dstBuf in
                    dsvpn_l3_encapsulate(handle, srcBase, item.request.count, dstBuf.baseAddress, cap)
                }
            }
            if res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 {
                fallbackOut.append(Data(scratchOut.prefix(res.len)))
            }
        }
        if !fallbackOut.isEmpty {
            sendNetworkDatagrams(fallbackOut, via: session)
        }
    }

    // MARK: - User-space UDP NAT (Scheme B: domestic non-DNS UDP direct route)

    private func forwardDirectUDPLocked(targetIP: UInt32, targetPort: UInt16, packet: Data, ihl: Int) {
        guard packet.count >= ihl + 8, let provider else { return }
        let srcIP = (UInt32(packet[12]) << 24) | (UInt32(packet[13]) << 16) | (UInt32(packet[14]) << 8) | UInt32(packet[15])
        let srcPort = (UInt16(packet[ihl]) << 8) | UInt16(packet[ihl + 1])
        let flowKey = "\(srcIP):\(srcPort):\(targetIP):\(targetPort)"
        let now = ProcessInfo.processInfo.systemUptime

        let session: NWUDPSession
        if let existing = directUDPSessions[flowKey] {
            session = existing
        } else {
            if directUDPSessions.count >= Self.maxDirectUDPFlows {
                evictOldestDirectUDPFlowLocked()
            }
            let remote = NWHostEndpoint(hostname: Self.ipString(targetIP), port: "\(targetPort)")
            let s = provider.createUDPSession(to: remote, from: nil)
            s.setReadHandler({ [weak self] datagrams, error in
                guard let self, error == nil, let datagrams, !datagrams.isEmpty else { return }
                self.queue.async {
                    guard self.directUDPSessions[flowKey] === s else { return }
                    self.handleDirectUDPReplyLocked(flowKey: flowKey, datagrams: datagrams)
                }
            }, maxDatagrams: 32)
            directUDPSessions[flowKey] = s
            session = s
        }

        directUDPMeta[flowKey] = (request: packet, ihl: ihl, lastActive: now)
        let udpOffset = ihl + 8
        let udpPayload = Data(packet[udpOffset...])
        session.writeDatagram(udpPayload) { _ in }
    }

    private func handleDirectUDPReplyLocked(flowKey: String, datagrams: [Data]) {
        guard running, let provider, let meta = directUDPMeta[flowKey] else { return }
        directUDPMeta[flowKey] = (request: meta.request, ihl: meta.ihl, lastActive: ProcessInfo.processInfo.systemUptime)
        var replies: [Data] = []
        var protos: [NSNumber] = []
        replies.reserveCapacity(datagrams.count)
        protos.reserveCapacity(datagrams.count)
        for dgram in datagrams {
            if let reply = L3PacketFilterRuntime.wrapIPv4UDPResponse(request: meta.request, ihl: meta.ihl, udpPayload: dgram) {
                replies.append(reply)
                protos.append(Self.protoV4)
            }
        }
        if !replies.isEmpty {
            provider.packetFlow.writePackets(replies, withProtocols: protos)
        }
    }

    private func flushExpiredDirectUDPFlowsLocked() {
        guard !directUDPMeta.isEmpty else { return }
        let now = ProcessInfo.processInfo.systemUptime
        let expired = directUDPMeta.compactMap { (k, v) in (now - v.lastActive >= Self.directUDPIdleTimeout) ? k : nil }
        guard !expired.isEmpty else { return }
        for key in expired {
            directUDPMeta.removeValue(forKey: key)
            if let s = directUDPSessions.removeValue(forKey: key) {
                s.setReadHandler({ _, _ in }, maxDatagrams: 0)
                s.cancel()
            }
        }
    }

    private func evictOldestDirectUDPFlowLocked() {
        guard let oldest = directUDPMeta.min(by: { $0.value.lastActive < $1.value.lastActive })?.key else { return }
        directUDPMeta.removeValue(forKey: oldest)
        if let s = directUDPSessions.removeValue(forKey: oldest) {
            s.setReadHandler({ _, _ in }, maxDatagrams: 0)
            s.cancel()
        }
    }

    private func resetDirectUDPFlowsLocked() {
        for (_, s) in directUDPSessions {
            s.setReadHandler({ _, _ in }, maxDatagrams: 0)
            s.cancel()
        }
        directUDPSessions.removeAll(keepingCapacity: true)
        directUDPMeta.removeAll(keepingCapacity: true)
    }

    private static func ipString(_ ip: UInt32) -> String {
        "\(ip >> 24).\((ip >> 16) & 0xFF).\((ip >> 8) & 0xFF).\(ip & 0xFF)"
    }
}

import Darwin
import DSVPNL3
import Foundation
import Network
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

    struct HealthSnapshot: Equatable {
        let rxPackets: UInt64
        let txPackets: UInt64
        let lastRxUptime: TimeInterval
        let lastTxUptime: TimeInterval
        let isRecentlyActive: Bool
    }

    enum PowerState: String {
        case active
        case idle
        case sleeping
    }

    private struct RXQueueState {
        var batches: [[Data]] = []
        var scheduled = false
    }

    weak var provider: NEPacketTunnelProvider?
    let queue = DispatchQueue(label: "\(AppIdentity.effectiveBundleID).l3.engine", qos: .userInitiated)
    private let queueKey = DispatchSpecificKey<UInt8>()
    let statsLock = OSAllocatedUnfairLock(initialState: (rx: UInt64(0), tx: UInt64(0), pIn: UInt64(0), pOut: UInt64(0), tunRxPkts: UInt64(0), tunTxPkts: UInt64(0), lastRx: TimeInterval(0), lastTx: TimeInterval(0)))

    var handle: OpaquePointer?
    var udpSession: NWUDPSession?
    private var timer: DispatchSourceTimer?
    private var powerState: PowerState = .active
    private var lastPacketActivityUptime: TimeInterval = ProcessInfo.processInfo.systemUptime
    var currentMTU: UInt16 = 1280
    var running = false
    private var readingFromFlow = false
    private var currentKind: WARPProtocol = .wg
    private var currentEndpoint: WARPEndpoint?
    var currentAccount: WARPAccount?
    private var sessionStateObs: NSKeyValueObservation?
    private var betterPathObs: NSKeyValueObservation?
    private var lastReconnectUptime: TimeInterval = 0
    private var reconnectBackoffCount = 0
    private var explicitReconnectTimestamps: [TimeInterval] = []
    private var consecutiveWriteErrors = 0
    private var sentReadyHandshake = false
    var scratchOut = [UInt8](repeating: 0, count: 4096)
    struct DirectDNSKey: Hashable {
        let srcIP: UInt32
        let srcPort: UInt16
        let txID: UInt16
    }

    struct ReverseDNATKey: Hashable {
        let proto: UInt8
        let clientPort: UInt16
        let remoteIP: UInt32
        let remotePort: UInt16
    }

    struct PendingDNATPacket {
        let packet: Data
        let proto: UInt8
        let srcPort: UInt16
        let dstPort: UInt16
        let fakeIP: UInt32
        let queuedAt: TimeInterval
    }

    final class DirectTCPFlow {
        enum Transport {
            case nwTCP(NWTCPConnection)
            case nwConn(NWConnection)
        }

        let flowID: UInt64
        let tupleKey: String
        let transport: Transport
        var pendingWrite = Data()
        var pendingToApp = Data()
        var writing = false
        var reading = false
        var isRemoteReady = false
        var eofFromApp = false
        var eofFromServer = false
        var lastActive: TimeInterval

        init(flowID: UInt64, tupleKey: String, connection: NWTCPConnection, now: TimeInterval) {
            self.flowID = flowID
            self.tupleKey = tupleKey
            self.transport = .nwTCP(connection)
            self.isRemoteReady = true
            self.lastActive = now
        }

        init(flowID: UInt64, tupleKey: String, transport: Transport, now: TimeInterval) {
            self.flowID = flowID
            self.tupleKey = tupleKey
            self.transport = transport
            self.isRemoteReady = {
                if case .nwTCP = transport { return true }
                return false
            }()
            self.lastActive = now
        }

        func cancel() {
            switch transport {
            case .nwTCP(let c): c.cancel()
            case .nwConn(let c): c.cancel()
            }
        }

        func writeClose() {
            switch transport {
            case .nwTCP(let c): c.writeClose()
            case .nwConn(let c): c.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
            }
        }
    }

    var l4Stack: OpaquePointer?
    var directTCPFlows: [UInt64: DirectTCPFlow] = [:]
    var directTCPTuples: [String: UInt64] = [:]
    var l4Scratch: [UInt8] = []
    var directDNSSession: NWUDPSession?
    struct PendingDirectTCPResolve {
        let host: String
        let preferIPv6: Bool
        let packet: Data
        let ihl: Int
        let targetIPv4: UInt32
        let targetIPv6: Data
        let targetPort: UInt16
        let createdAt: TimeInterval
    }
    var pendingDirectDNS: [UInt16: (clientTxID: UInt16, request: Data, ihl: Int, qname: String, sentAt: TimeInterval, retried: Bool)] = [:]
    var pendingDirectTCPResolve: [String: [PendingDirectTCPResolve]] = [:]
    var inFlightDirectResolveTxIDs: [UInt16: (host: String, preferIPv6: Bool, sentAt: TimeInterval, retried: Bool)] = [:]
    var nextDirectDNSTxID: UInt16 = 1
    var lastL4ActivityUptime: TimeInterval = 0
    var directDNSCache: [String: (ip: String, expiresAt: TimeInterval)] = [:]
    var directDNSv6Cache: [String: (ip: String, expiresAt: TimeInterval)] = [:]
    var directDNSPacketCache: [String: (dnsPayload: Data, expiresAt: TimeInterval)] = [:]
    var proxyDNSCache: [String: (ip: UInt32, expiresAt: TimeInterval)] = [:]
    var inFlightProxyDNS: [UInt16: (qname: String, qtype: UInt16, srcPort: UInt16, sentAt: TimeInterval)] = [:]
    var pendingProxyDNAT: [String: [PendingDNATPacket]] = [:]
    var proxyRevDNAT: [ReverseDNATKey: (fakeIP: UInt32, lastUsed: TimeInterval)] = [:]
    var nextProxyDNSTxID: UInt16 = 1
    var nextProxyDNSPort: UInt16 = 45000
    var sniCheckedFlows = Set<String>()
    var sniCheckedOrder: [String] = []
    var sniReassemblyTCP: [String: (buf: Data, nextSeq: UInt32, packets: Int, createdAt: TimeInterval)] = [:]
    var sniReassemblyQUIC: [String: (buf: [UInt8], maxLen: Int, packets: Int, createdAt: TimeInterval)] = [:]
    var quicScratchBuf = [UInt8](repeating: 0, count: 4096)
    var sniHostScratch = [UInt8](repeating: 0, count: 256)
    var isLowMemoryMode = false
    var lastMemoryPressureUptime: TimeInterval = 0
    var totalPendingToAppBytes: Int = 0
    var privacyMode: UserSettings.PrivacyProtectionMode = .standard
    var directDNSCandidates: [String] = ["223.5.5.5", "119.29.29.29"]
    var directFallbackDNSIP: String = "223.5.5.5"
    var proxyFallbackDNSIPv4: UInt32 = 0x0909_0909
    // Phase 2 state: In-Tunnel DoT, Double-Hop SOCKS5, IPv6 FakeIP DNAT
    var inTunnelStack: OpaquePointer?
    var inTunnelLocalPorts = Set<UInt16>()
    var nextInTunnelPort: UInt16 = 50000
    var inTunnelDoTSession: InTunnelDoTSession?
    var nextDoTTxID: UInt16 = 1
    var inTunnelDoTIP: String = "9.9.9.9"
    var inTunnelDoTSNI: String = "dns.quad9.net"
    var inTunnelDoTPort: UInt16 = 853
    var useInTunnelDoT: Bool = false
    private var timerIntervalMs: Int = 0
    var memoryPressureSource: DispatchSourceMemoryPressure?
    var proxyDNSv6Cache: [String: (ip: Data, expiresAt: TimeInterval)] = [:]
    var pendingProxyDNATv6: [String: [PendingDNATv6Packet]] = [:]
    var proxyRevDNATv6: [ReverseDNATv6Key: (fakeIPv6: Data, lastUsed: TimeInterval)] = [:]
    // Scheme B: user-space UDP NAT for domestic non-DNS UDP (QUIC/gaming/STUN).
    // All accesses happen on `queue`, so no extra lock is required.
    var directUDPSessions: [String: NWUDPSession] = [:]   // key: "srcIP:srcPort:dstIP:dstPort"
    var directUDPMeta: [String: (request: Data, ihl: Int, lastActive: TimeInterval)] = [:]
    var directUDPInFlightWrites: Int = 0
    let filterLock = OSAllocatedUnfairLock<L3PacketFilterRuntime?>(initialState: nil)
    private let rxQueueLock = OSAllocatedUnfairLock<RXQueueState>(initialState: RXQueueState())
    private let writeStateLock = OSAllocatedUnfairLock<(generation: UInt64, inFlight: Int, hadErrors: Bool)>(initialState: (0, 0, false))

    private static let writeErrorReconnectThreshold = 5
    private static let maxPendingRXBatches = 16
    private static let maxRXBatchesPerSlice = 16
    private static let maxInFlightWrites = 128
    private static let l4ActiveTickIntervalMs = 20
    private static let activeTickIntervalMs = 250
    private static let idleTickIntervalMs = 5_000
    private static let idleThresholdSeconds: TimeInterval = 3.0
    static let protoV4 = NSNumber(value: AF_INET)
    static let protoV6 = NSNumber(value: AF_INET6)
    static let maxDirectTCPFlows: Int = max(1, Int(dsvpn_l4_max_tcp_flows()))
    static let directTCPReclaimThreshold: Int = max(1, (maxDirectTCPFlows * 85) / 100)
    static let maxGlobalPendingToAppBytes: Int = 1_572_864
    static let maxDirectUDPFlows = 128
    static let maxDirectUDPInFlightWrites = 128
    static let directDNSStaleGraceSeconds: TimeInterval = 300
    static let directUDPIdleTimeout: TimeInterval = 60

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
        self.queue.setSpecific(key: queueKey, value: 1)
    }

    private func syncOnQueue<T>(_ work: () -> T) -> T {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            return work()
        }
        return queue.sync(execute: work)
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
        syncOnQueue {
            self.teardownLocked()
            self.handle = handle
            self.currentKind = endpoint.kind
            self.currentEndpoint = endpoint
            self.currentAccount = account
            self.udpSession = session
            self.consecutiveWriteErrors = 0
            self.reconnectBackoffCount = 0
            self.explicitReconnectTimestamps.removeAll(keepingCapacity: true)
            self.sentReadyHandshake = false
            self.lastPacketActivityUptime = ProcessInfo.processInfo.systemUptime
            self.powerState = .active
            self.running = true
            self.attachSessionObserversLocked(session)
            self.attachUDPReadHandler(session)
            self.startTimerLocked()
            self.startMemoryPressureMonitorLocked()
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
        syncOnQueue {
            self.sessionStateObs?.invalidate(); self.sessionStateObs = nil
            self.betterPathObs?.invalidate(); self.betterPathObs = nil
            self.teardownPersistentDoTSessionLocked(fallbackPending: true)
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
            self.reconnectBackoffCount = 0
            self.explicitReconnectTimestamps.removeAll(keepingCapacity: true)
            self.sentReadyHandshake = false
            self.lastPacketActivityUptime = ProcessInfo.processInfo.systemUptime
            self.setPowerStateLocked(.active)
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

    func configurePrivacy(preferences: UserSettings) {
        syncOnQueue {
            privacyMode = preferences.privacyMode
            let customV4List = Set(preferences.customIPv4DNSServers())
            let availableDirect = ["223.5.5.5", "119.29.29.29", "223.6.6.6", "119.28.28.28"].filter { !customV4List.contains($0) }
            directDNSCandidates = availableDirect.isEmpty ? ["223.6.6.6", "119.28.28.28"] : Array(availableDirect.prefix(2))
            directFallbackDNSIP = directDNSCandidates[0]
            directDNSPacketCache.removeAll(keepingCapacity: true)
            let customV4 = Self.parseIPv4(preferences.customIPv4DNSServers().first)
            if preferences.privacyMode == .off {
                proxyFallbackDNSIPv4 = customV4 ?? 0x0101_0101
            } else {
                proxyFallbackDNSIPv4 = customV4 ?? 0x0909_0909
            }
            let dot = preferences.preferredInTunnelDoTEndpoint()
            inTunnelDoTIP = dot.ip
            inTunnelDoTSNI = dot.sni
            inTunnelDoTPort = dot.port
            // Standard mode already tunnels proxy DNS inside WireGuard's ChaCha20-Poly1305 encryption;
            // only enable userspace TCP+TLS DoT over smoltcp in strict mode or explicit tls:// DNS.
            useInTunnelDoT = (preferences.privacyMode == .strict)
                || (preferences.privacyMode != .off && preferences.preferredProxyDoTServerName() != nil)
            teardownPersistentDoTSessionLocked(fallbackPending: false)
        }
    }

    private static func parseIPv6(_ host: String) -> Data? {
        var addr = in6_addr()
        guard host.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Data($0) }
    }

    func makeFilter(_ policy: ProviderRoutingPolicy, preferences: UserSettings = UserSettings()) -> L3PacketFilterRuntime {
        let blockExternal = preferences.privacyMode != .off
        let allowedDNS = Set(preferences.customIPv4DNSServers().compactMap { Self.parseIPv4($0) })
        var allowedDoTV4: Set<UInt32> = []
        var allowedDoTV6: Set<Data> = []
        if blockExternal, preferences.preferredProxyDoTServerName() != nil {
            let customIPs = preferences.customDNSIPs()
            let fallbackServers = preferences.addressFamily == .ipv6
                ? UserSettings.defaultProxyDoHBootstrapIPv6 : UserSettings.defaultProxyDoHBootstrapIPs
            for host in (customIPs.isEmpty ? fallbackServers : customIPs) {
                if let v4 = Self.parseIPv4(host) { allowedDoTV4.insert(v4) }
                else if let v6 = Self.parseIPv6(host) { allowedDoTV6.insert(v6) }
            }
        }
        switch policy {
        case .global:
            return L3PacketFilterRuntime(
                compiled: .globalPassThrough(),
                isGlobalMode: true,
                useFakeIP: false,
                blockExternalDNS: blockExternal,
                allowedPlainDNSIPs: allowedDNS,
                allowedDoTIPv4s: allowedDoTV4,
                allowedDoTIPv6s: allowedDoTV6
            )
        case .split(let index):
            return L3PacketFilterRuntime(index: index, useFakeIP: true, useIPv6FakeIP: preferences.addressFamily == .ipv6, blockExternalDNS: blockExternal, allowedPlainDNSIPs: allowedDNS)
        }
    }

    // Drain packet batches on their own queue before changing generation. Do not inherit
    // DNS answers, policy decisions or outstanding direct sockets from the old ruleset.
    func configureMTU(_ mtu: Int) {
        syncOnQueue {
            currentMTU = UInt16(max(1280, min(1500, mtu)))
            if let st = l4Stack { dsvpn_l4_set_mtu(st, currentMTU) }
            if let st = inTunnelStack { dsvpn_l4_set_mtu(st, currentMTU) }
        }
    }

    func installFilter(_ filter: L3PacketFilterRuntime) {
        syncOnQueue {
            resetDirectDNSSessionLocked()
            resetDirectUDPFlowsLocked()
            resetDirectTCPFlowsLocked()
            resetProxyDNATLocked()
            if filter.useFakeIP && l4Stack == nil {
                l4Stack = dsvpn_l4_new(currentMTU)
            } else if !filter.useFakeIP, let st = l4Stack {
                dsvpn_l4_free(st)
                l4Stack = nil
            }
            filterLock.withLock { $0 = filter }
        }
    }

    func currentFilter() -> L3PacketFilterRuntime? { filterLock.withLock { $0 } }

    func directRouteIPs() -> [IPv4CIDR] { filterLock.withLock { $0 }?.currentDirectIPv4s() ?? [] }
    func directRouteVersion() -> UInt64 { filterLock.withLock { $0 }?.directIPVersionValue() ?? 0 }

    var policyTransition = false
    func setPolicyTransition(_ active: Bool) {
        syncOnQueue {
            policyTransition = active
            if active {
                resetDirectDNSSessionLocked()
                resetDirectUDPFlowsLocked()
                resetDirectTCPFlowsLocked()
                resetProxyDNATLocked()
                rxQueueLock.withLock {
                    $0.batches.removeAll(keepingCapacity: false)
                    $0.scheduled = false
                }
            } else if running, let session = udpSession {
                let shouldResume: Bool = rxQueueLock.withLock { st in
                    guard !st.batches.isEmpty, !st.scheduled else { return false }
                    st.scheduled = true
                    return true
                }
                if shouldResume {
                    queue.async { [weak self] in
                        self?.drainRXSliceLocked(for: session)
                    }
                }
            }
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


    /// Suspends periodic timers and tears down idle DoT session while the device is asleep.
    func enterSleep() {
        queue.async { [weak self] in
            guard let self, self.running else { return }
            self.setPowerStateLocked(.sleeping)
            if let session = self.inTunnelDoTSession,
               session.queuedQueries.isEmpty && session.inFlightByTxID.isEmpty {
                self.teardownPersistentDoTSessionLocked(fallbackPending: false)
            }
        }
    }

    /// Resumes active timer cadence, clears low-memory downshift, and rebuilds UDP session on wake.
    func exitSleepAndWake(reason: String = "wake") {
        queue.async { [weak self] in
            guard let self, self.running else { return }
            self.isLowMemoryMode = false
            if let st = self.l4Stack { dsvpn_l4_set_low_memory(st, 0) }
            if let st = self.inTunnelStack { dsvpn_l4_set_low_memory(st, 0) }
            self.lastPacketActivityUptime = ProcessInfo.processInfo.systemUptime
            self.setPowerStateLocked(.active)
            self.reconnectUDPLocked(reason: reason)
        }
    }

    /// Rebuilds the underlying NWUDPSession and BoringTun session after device sleep/wake or network path changes.
    func reconnectForWake(reason: String = "wake") {
        queue.async { [weak self] in
            guard let self else { return }
            self.lastPacketActivityUptime = ProcessInfo.processInfo.systemUptime
            if self.powerState != .active {
                self.setPowerStateLocked(.active)
            }
            if reason == "interfaceSwitch" || reason == "pathRecovered" {
                self.resetDirectDNSSessionLocked(releaseCapacity: false)
                for (_, s) in self.directUDPSessions {
                    self.cancelUDPSession(s)
                }
                self.directUDPSessions.removeAll(keepingCapacity: true)
                self.directUDPMeta.removeAll(keepingCapacity: true)
            }
            self.reconnectUDPLocked(reason: reason)
        }
    }

    private func resetFlowBuffersLocked() {
        rxQueueLock.withLock {
            $0.batches.removeAll(keepingCapacity: true)
            $0.scheduled = false
        }
        writeStateLock.withLock { st in
            st.generation &+= 1
            st.inFlight = 0
            st.hadErrors = false
        }
    }

    private func attachSessionObserversLocked(_ session: NWUDPSession) {
        sessionStateObs?.invalidate()
        betterPathObs?.invalidate()
        betterPathObs = session.observe(\.hasBetterPath, options: [.new]) { [weak self] observed, _ in
            guard observed.hasBetterPath else { return }
            self?.queue.async {
                guard let self, self.running, self.powerState != .sleeping, self.udpSession === observed else { return }
                guard (self.provider?.defaultPath?.status ?? .satisfied) == .satisfied else { return }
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
                    guard self.powerState != .sleeping,
                          (self.provider?.defaultPath?.status ?? .satisfied) == .satisfied else { return }
                    self.reconnectUDPLocked(reason: "sessionState-\(state.rawValue)")
                }
            }
        }
    }

    private func reconnectUDPLocked(reason: String) {
        guard running, powerState != .sleeping,
              let endpoint = currentEndpoint, let account = currentAccount else { return }
        guard (provider?.defaultPath?.status ?? .satisfied) == .satisfied else { return }
        let now = ProcessInfo.processInfo.systemUptime
        let isExplicitRecovery = reason == "wake" || reason == "ipc-wake" || reason == "pathRecovered" || reason == "interfaceSwitch"
        if isExplicitRecovery {
            explicitReconnectTimestamps = explicitReconnectTimestamps.filter { now - $0 < 60.0 }
        }
        let allowFastExplicit = isExplicitRecovery && explicitReconnectTimestamps.count < 4
        let minGap: TimeInterval
        if allowFastExplicit {
            minGap = 0.5
        } else {
            minGap = min(30.0, 1.5 * pow(2.0, Double(min(reconnectBackoffCount, 4))))
        }
        guard now - lastReconnectUptime >= minGap else { return }
        lastReconnectUptime = now
        if allowFastExplicit {
            explicitReconnectTimestamps.append(now)
        } else {
            reconnectBackoffCount = min(reconnectBackoffCount + 1, 5)
        }

        guard let nextHandle = try? makeHandle(account: account),
              let nextSession = try? makeUDPSession(endpoint: endpoint) else { return }

        sessionStateObs?.invalidate(); sessionStateObs = nil
        betterPathObs?.invalidate(); betterPathObs = nil
        teardownPersistentDoTSessionLocked(fallbackPending: true)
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
        if isExplicitRecovery {
            resetDirectTCPFlowsLocked()
        }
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
        syncOnQueue {
            self.running = false
            self.teardownLocked()
        }
    }

    func snapshot() -> TrafficSnapshot {
        statsLock.withLock {
            TrafficSnapshot(rxBytes: $0.rx, txBytes: $0.tx, packetsFromSystem: $0.pIn, packetsToSystem: $0.pOut)
        }
    }

    func healthSnapshot() -> HealthSnapshot {
        let now = ProcessInfo.processInfo.systemUptime
        return statsLock.withLock { st in
            let lastAny = max(st.lastRx, st.lastTx)
            return HealthSnapshot(
                rxPackets: st.tunRxPkts,
                txPackets: st.tunTxPkts,
                lastRxUptime: st.lastRx,
                lastTxUptime: st.lastTx,
                isRecentlyActive: lastAny > 0 && (now - lastAny) < 10.0
            )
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
        reconnectBackoffCount = 0
        explicitReconnectTimestamps.removeAll(keepingCapacity: true)
        sentReadyHandshake = false
        timer?.cancel()
        timer = nil
        timerIntervalMs = 0
        stopMemoryPressureMonitorLocked()
        if let session = udpSession {
            session.setReadHandler({ _, _ in }, maxDatagrams: 0)
            session.cancel()
            udpSession = nil
        }
        resetDirectDNSSessionLocked(releaseCapacity: true)
        resetDirectUDPFlowsLocked(releaseCapacity: true)
        resetDirectTCPFlowsLocked(releaseCapacity: true)
        resetProxyDNATLocked(releaseCapacity: true)
        if let st = l4Stack {
            dsvpn_l4_free(st)
            l4Stack = nil
        }
        l4Scratch.removeAll(keepingCapacity: false)
        if let h = handle {
            dsvpn_l3_free(h)
            handle = nil
        }
    }

    private func markActivityLocked() {
        lastPacketActivityUptime = ProcessInfo.processInfo.systemUptime
        if powerState == .idle {
            setPowerStateLocked(.active)
        }
    }

    private func setPowerStateLocked(_ next: PowerState) {
        if next == powerState && (next == .sleeping || timer != nil) { return }
        powerState = next
        if next == .sleeping {
            timer?.cancel()
            timer = nil
            timerIntervalMs = 0
            return
        }
        startTimerLocked()
    }

    func markL4ActivityLocked() {
        lastL4ActivityUptime = ProcessInfo.processInfo.systemUptime
        syncTimerCadenceLocked()
    }

    private func desiredTimerIntervalMsLocked() -> Int {
        guard powerState == .active else { return Self.idleTickIntervalMs }
        let now = ProcessInfo.processInfo.systemUptime
        let hasActiveL4Work = !pendingDirectTCPResolve.isEmpty
            || !(inTunnelDoTSession?.inFlightByTxID.isEmpty ?? true)
            || (inTunnelDoTSession.map { !$0.isTLSReady } ?? false)
            || directTCPFlows.values.contains(where: { !$0.pendingToApp.isEmpty || !$0.pendingWrite.isEmpty })
        if hasActiveL4Work || ((!directTCPFlows.isEmpty || inTunnelDoTSession != nil) && (now - lastL4ActivityUptime) < 2.0) {
            return Self.l4ActiveTickIntervalMs
        }
        return Self.activeTickIntervalMs
    }

    func syncTimerCadenceLocked() {
        guard running, powerState != .sleeping else { return }
        let desired = desiredTimerIntervalMsLocked()
        if timer == nil || timerIntervalMs != desired {
            startTimerLocked()
        }
    }

    private func startTimerLocked() {
        timer?.cancel()
        guard powerState != .sleeping else {
            timer = nil
            timerIntervalMs = 0
            return
        }
        let intervalMs = desiredTimerIntervalMsLocked()
        timerIntervalMs = intervalMs
        let leewayMs = intervalMs <= Self.l4ActiveTickIntervalMs ? 5 : (powerState == .active ? 50 : 1_000)
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + .milliseconds(intervalMs), repeating: .milliseconds(intervalMs), leeway: .milliseconds(leewayMs))
        t.setEventHandler { [weak self] in
            autoreleasepool {
                guard let self, self.running, self.powerState != .sleeping,
                      let handle = self.handle, let session = self.udpSession else { return }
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
                if !self.pendingDirectDNS.isEmpty || !self.inFlightDirectResolveTxIDs.isEmpty || !self.pendingDirectTCPResolve.isEmpty {
                    self.flushExpiredDirectDNSLocked(handle: handle, session: session)
                }
                self.flushExpiredDirectUDPFlowsLocked()
                if !self.directTCPFlows.isEmpty {
                    self.pollL4AndPumpLocked()
                    self.flushExpiredDirectTCPFlowsLocked()
                }
                if !self.pendingProxyDNAT.isEmpty || !self.pendingProxyDNATv6.isEmpty || !self.inFlightProxyDNS.isEmpty {
                    self.flushExpiredProxyDNATLocked()
                }
                if !self.sniReassemblyTCP.isEmpty || !self.sniReassemblyQUIC.isEmpty {
                    self.flushExpiredSNIReassemblyLocked()
                }
                self.checkLowMemoryRecoveryLocked()
                if let session = self.inTunnelDoTSession, !session.isTLSReady,
                   ProcessInfo.processInfo.systemUptime - session.lastActivity >= 1.8 {
                    self.teardownPersistentDoTSessionLocked(fallbackPending: true)
                }
                if let handle = self.handle, let udp = self.udpSession, self.inTunnelStack != nil {
                    var toNet: [Data] = []
                    self.pumpInTunnelStackLocked(handle: handle, outgoing: &toNet)
                    if !toNet.isEmpty { self.sendNetworkDatagrams(toNet, via: udp) }
                }
                // Downshift to 5s idle cadence when no active L4/UDP/DNS flows and no recent packet I/O.
                if self.powerState == .active {
                    if self.directTCPFlows.isEmpty,
                       self.directUDPSessions.isEmpty,
                       self.pendingDirectDNS.isEmpty,
                       self.pendingDirectTCPResolve.isEmpty,
                       self.inFlightDirectResolveTxIDs.isEmpty,
                       self.pendingProxyDNAT.isEmpty,
                       self.pendingProxyDNATv6.isEmpty,
                       self.inFlightProxyDNS.isEmpty,
                       (self.inTunnelDoTSession?.inFlightByTxID.isEmpty ?? true) {
                        let now = ProcessInfo.processInfo.systemUptime
                        if now - self.lastPacketActivityUptime >= Self.idleThresholdSeconds {
                            self.setPowerStateLocked(.idle)
                        } else {
                            self.syncTimerCadenceLocked()
                        }
                    } else {
                        self.syncTimerCadenceLocked()
                    }
                }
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

                    var didIngestL4 = false
                    for packet in packets {
                        guard !packet.isEmpty else { continue }
                        var wirePacket = packet
                        if let filter {
                            switch filter.evaluateOutbound(packet) {
                            case .allow:
                                if filter.useFakeIP {
                                    switch self.evaluateSNISniffLocked(packet: packet, filter: filter) {
                                    case .allow:
                                        break
                                    case .reject(let isTCP):
                                        if isTCP, let rst = L3PacketFilterRuntime.buildTCPRstResponse(request: packet) {
                                            localReplies.append(rst)
                                            localProtocols.append(Self.protoV4)
                                        }
                                        continue
                                    case .steerDirectUDP(let host, let dstIP, let dstPort, let ihl):
                                        self.forwardDirectUDPLocked(host: host, targetIP: dstIP, targetPort: dstPort, packet: packet, ihl: ihl)
                                        continue
                                    case .steerProxy:
                                        break
                                    }
                                }
                            case .drop:
                                continue
                            case .localReply(let reply, let af):
                                localReplies.append(reply)
                                localProtocols.append(af == AF_INET6 ? Self.protoV6 : Self.protoV4)
                                continue
                            case .directDNS(let qname, let origPacket, let ihl):
                                self.forwardDirectDNSLocked(qname: qname, packet: origPacket, ihl: ihl)
                                continue
                            case .directUDP(let host, let targetIP, let targetPort, let origPacket, let ihl):
                                if host == nil, filter.useFakeIP, (targetPort == 443 || targetPort == 8443),
                                   case .steerProxy(let sniffedHost, let dstIP) = self.evaluateSNISniffLocked(packet: origPacket, filter: filter) {
                                    filter.recordExternalEvent(
                                        proto: "QUIC", host: sniffedHost, port: targetPort, ip: Self.ipString(dstIP),
                                        action: .proxy, detail: "SNI-PROXY", bytes: UInt64(origPacket.count),
                                        note: "QUIC SNI 纠偏代理"
                                    )
                                    wirePacket = origPacket
                                    break
                                }
                                self.forwardDirectUDPLocked(host: host, targetIP: targetIP, targetPort: targetPort, packet: origPacket, ihl: ihl)
                                continue
                            case .directTCP(let host, let targetIP, let targetPort, let origPacket, let ihl):
                                self.handleDirectTCPLocked(host: host, targetIP: targetIP, targetPort: targetPort, packet: origPacket, ihl: ihl, localReplies: &localReplies, localProtocols: &localProtocols)
                                didIngestL4 = true
                                continue
                            case .directTCPv6(let host, let targetIPv6, let targetPort, let origPacket):
                                self.handleDirectTCPv6Locked(host: host, targetIPv6: targetIPv6, targetPort: targetPort, packet: origPacket, localReplies: &localReplies, localProtocols: &localProtocols)
                                didIngestL4 = true
                                continue
                            case .proxyFakeIP(let qname, let fakeIP, let proto, let srcPort, let dstPort, let origPacket, _):
                                guard let rewritten = self.resolveOrQueueProxyFakeIPLocked(
                                    qname: qname, fakeIP: fakeIP, proto: proto,
                                    srcPort: srcPort, dstPort: dstPort, packet: origPacket,
                                    handle: handle, outgoing: &outgoing
                                ) else { continue }
                                wirePacket = rewritten
                            case .proxyFakeIPv6(let qname, let fakeIPv6, let proto, let srcPort, let dstPort, let origPacket):
                                guard let rewritten = self.resolveOrQueueProxyFakeIPv6Locked(
                                    qname: qname, fakeIPv6: fakeIPv6, proto: proto,
                                    srcPort: srcPort, dstPort: dstPort, packet: origPacket,
                                    handle: handle, outgoing: &outgoing
                                ) else { continue }
                                wirePacket = rewritten
                            }
                        }
                        txBytes &+= UInt64(wirePacket.count)
                        let res = wirePacket.withUnsafeBytes { srcBuf -> DSVPNL3Result in
                            guard let srcBase = srcBuf.bindMemory(to: UInt8.self).baseAddress else {
                                return DSVPNL3Result(action: DSVPN_L3_ERR, len: 0)
                            }
                            return self.scratchOut.withUnsafeMutableBufferPointer { dstBuf in
                                dsvpn_l3_encapsulate(handle, srcBase, wirePacket.count, dstBuf.baseAddress, cap)
                            }
                        }
                        if res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 {
                            outgoing.append(Data(self.scratchOut.prefix(res.len)))
                        }
                    }
                    if didIngestL4 {
                        self.pollL4AndPumpLocked()
                        self.syncTimerCadenceLocked()
                    }

                    if !localReplies.isEmpty, let provider = self.provider {
                        provider.packetFlow.writePackets(localReplies, withProtocols: localProtocols)
                    }
                    if !packets.isEmpty {
                        self.markActivityLocked()
                    }
                    if txBytes > 0 {
                        let pktCount = UInt64(outgoing.count)
                        let nowUptime = ProcessInfo.processInfo.systemUptime
                        self.statsLock.withLock {
                            $0.tx &+= txBytes
                            $0.pIn &+= pktCount
                            $0.tunTxPkts &+= pktCount
                            $0.lastTx = nowUptime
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
        }, maxDatagrams: 32)
    }

    /// Processes at most `maxRXBatchesPerSlice` RX batches per turn then yields `self.queue` so
    /// outbound TCP ACKs and WireGuard 120s rekey timer ticks can never be starved by heavy downloads.
    private func drainRXSliceLocked(for session: NWUDPSession) {
        var hasMore = false
        autoreleasepool {
            guard self.running, !self.policyTransition, self.udpSession === session, let handle = self.handle, let provider = self.provider else {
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
            guard !slice.isEmpty else { return }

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
                                var pkt = Data(self.scratchOut.prefix(res.len))
                                if self.handleInTunnelTCPPacketLocked(pkt, handle: handle, toNetwork: &toNetwork) {
                                    drainGuard = 64
                                    break
                                }
                                if self.handleInternalProxyDNSResponseLocked(pkt, handle: handle, toNetwork: &toNetwork) {
                                    drainGuard = 64
                                    break
                                }
                                self.applyReverseProxyDNATLocked(&pkt)
                                filter?.observeInbound(pkt)
                                toTunnelPackets.append(pkt)
                                toTunnelProtocols.append(Self.protoV4)
                                rxBytes &+= UInt64(pkt.count)
                            }
                            drainGuard = 64
                        case DSVPN_L3_WRITE_TO_TUNNEL_V6:
                            if res.len > 0 {
                                var pkt = Data(self.scratchOut.prefix(res.len))
                                self.applyReverseProxyDNATv6Locked(&pkt)
                                toTunnelPackets.append(pkt)
                                toTunnelProtocols.append(Self.protoV6)
                                rxBytes &+= UInt64(pkt.count)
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
                self.reconnectBackoffCount = 0
                self.markActivityLocked()
                let pktCount = UInt64(toTunnelPackets.count)
                let nowUptime = ProcessInfo.processInfo.systemUptime
                self.statsLock.withLock {
                    $0.rx &+= rxBytes
                    $0.pOut &+= pktCount
                    $0.tunRxPkts &+= pktCount
                    $0.lastRx = nowUptime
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

    func sendNetworkDatagrams(_ datagrams: [Data], via session: NWUDPSession) {
        // Always allow WireGuard control packets (Handshake Initiation=1, Response=2, Cookie=3) through,
        // and apply an in-flight write cap only to pure bulk data batches to prevent unbounded completion closures.
        let containsControl = datagrams.contains { pkt in
            guard let first = pkt.first else { return false }
            return first == 1 || first == 2 || first == 3
        }
        let writeTicket: (allowed: Bool, generation: UInt64) = writeStateLock.withLock { st in
            if !containsControl && st.inFlight >= Self.maxInFlightWrites {
                return (false, st.generation)
            }
            st.inFlight += 1
            return (true, st.generation)
        }
        guard writeTicket.allowed else { return }
        let gen = writeTicket.generation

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
            let outcome: (isCurrent: Bool, shouldClearErrors: Bool) = self.writeStateLock.withLock { st in
                guard st.generation == gen else { return (false, false) }
                if st.inFlight > 0 { st.inFlight -= 1 }
                if error != nil {
                    st.hadErrors = true
                    return (true, false)
                }
                if st.hadErrors {
                    st.hadErrors = false
                    return (true, true)
                }
                return (true, false)
            }
            guard outcome.isCurrent else { return }
            if let error {
                self.queue.async {
                    guard self.running, self.udpSession === session else { return }
                    self.consecutiveWriteErrors += 1
                    if self.consecutiveWriteErrors >= Self.writeErrorReconnectThreshold {
                        let count = self.consecutiveWriteErrors
                        self.consecutiveWriteErrors = 0
                        self.writeStateLock.withLock { if $0.generation == gen { $0.hadErrors = false } }
                        Diagnostics.record("native L3 UDP write failed \(count)x: \(error.localizedDescription), reconnecting", process: "tunnel")
                        self.reconnectUDPLocked(reason: "udp-write-error")
                    }
                }
            } else if outcome.shouldClearErrors {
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
}

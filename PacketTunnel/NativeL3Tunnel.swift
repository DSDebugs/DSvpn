import Darwin
import DSVPNL3
import Foundation
import NetworkExtension
import os

/// Pure L3 WireGuard / AmneziaWG tunnel powered by Rust BoringTun + Apple NWUDPSession.
/// Bypasses Go and gVisor completely so PacketTunnel RSS stays ~6-10 MiB at full line rate.
final class NativeL3Tunnel: @unchecked Sendable {
    struct TrafficSnapshot: Equatable {
        let rxBytes: UInt64
        let txBytes: UInt64
        let packetsFromSystem: UInt64
        let packetsToSystem: UInt64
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
    private var scratchOut = [UInt8](repeating: 0, count: 4096)
    private var packetFilter: L3PacketFilterRuntime?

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
            self.udpSession = session
            self.running = true
            self.attachUDPReadHandler(session)
            self.startTimerLocked()
            self.sendForceHandshakeLocked()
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
            self.udpSession = nextSession
            self.running = true
            self.attachUDPReadHandler(nextSession)
            self.sendForceHandshakeLocked()
            self.startFlowReadLoopLocked()
        }
    }

    func reloadPacketFilter(splitMode: Bool) {
        let nextFilter: L3PacketFilterRuntime? = splitMode
            ? SplitRuleStore.shared.loadCompiled().map(L3PacketFilterRuntime.init(compiled:))
            : nil
        queue.async {
            self.packetFilter = nextFilter
        }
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
        timer?.cancel()
        timer = nil
        if let session = udpSession {
            session.setReadHandler({ _, _ in }, maxDatagrams: 0)
            session.cancel()
            udpSession = nil
        }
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
            guard let self, self.running, let handle = self.handle, let session = self.udpSession else { return }
            let cap = self.scratchOut.count
            let res = self.scratchOut.withUnsafeMutableBufferPointer { buf in
                dsvpn_l3_tick(handle, buf.baseAddress, cap)
            }
            if res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 {
                let datagram = Data(self.scratchOut.prefix(res.len))
                self.sendNetworkDatagrams([datagram], via: session)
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
                self.readingFromFlow = false
                guard self.running, let handle = self.handle, let session = self.udpSession else { return }
                var outgoing: [Data] = []
                outgoing.reserveCapacity(packets.count)
                var localReplies: [Data] = []
                var localProtocols: [NSNumber] = []
                var txBytes: UInt64 = 0
                let cap = self.scratchOut.count
                let filter = self.packetFilter

                for packet in packets {
                    guard !packet.isEmpty else { continue }
                    if let filter {
                        switch filter.evaluateOutbound(packet) {
                        case .allow:
                            break
                        case .drop:
                            continue
                        case .localReply(let reply):
                            localReplies.append(reply)
                            localProtocols.append(NSNumber(value: AF_INET))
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

    // MARK: - Inbound: NWUDPSession -> BoringTun -> NEPacketTunnelFlow

    private func attachUDPReadHandler(_ session: NWUDPSession) {
        session.setReadHandler({ [weak self] datagrams, error in
            guard let self else { return }
            if let error {
                Diagnostics.record("native L3 UDP read error: \(error.localizedDescription)", process: "tunnel")
                return
            }
            guard let datagrams, !datagrams.isEmpty else { return }
            self.queue.async {
                guard self.running, self.udpSession === session, let handle = self.handle, let provider = self.provider else { return }
                var toTunnelPackets: [Data] = []
                var toTunnelProtocols: [NSNumber] = []
                var toNetwork: [Data] = []
                var rxBytes: UInt64 = 0
                toTunnelPackets.reserveCapacity(datagrams.count)
                toTunnelProtocols.reserveCapacity(datagrams.count)
                let cap = self.scratchOut.count

                for datagram in datagrams {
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
                                toTunnelPackets.append(Data(self.scratchOut.prefix(res.len)))
                                toTunnelProtocols.append(NSNumber(value: AF_INET))
                                rxBytes &+= UInt64(res.len)
                            }
                            drainGuard = 64
                        case DSVPN_L3_WRITE_TO_TUNNEL_V6:
                            if res.len > 0 {
                                toTunnelPackets.append(Data(self.scratchOut.prefix(res.len)))
                                toTunnelProtocols.append(NSNumber(value: AF_INET6))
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
        }, maxDatagrams: 64)
    }

    // MARK: - AmneziaWG Handshake Obfuscation & UDP Send

    private func sendNetworkDatagrams(_ datagrams: [Data], via session: NWUDPSession) {
        if currentKind != .awg {
            session.writeMultipleDatagrams(datagrams) { _ in }
            return
        }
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
        session.writeMultipleDatagrams(expanded) { _ in }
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
}

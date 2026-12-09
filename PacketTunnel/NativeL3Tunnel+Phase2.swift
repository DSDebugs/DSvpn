import Darwin
import DSVPNL3
import Foundation
import Network
import NetworkExtension
import Security

// MARK: - Phase 2 & 3 Engines: Persistent Multiplexed In-Tunnel DoT, QUIC+TCP SNI Steering, Double-Hop SOCKS5 (IP & Domain), IPv6 FakeIP L4

extension NativeL3Tunnel {

    enum SNISniffDecision {
        case allow
        case reject(isTCP: Bool)
        case steerDirectUDP(host: String, dstIP: UInt32, dstPort: UInt16, ihl: Int)
    }

    struct PendingDNATv6Packet {
        let packet: Data
        let proto: UInt8
        let srcPort: UInt16
        let dstPort: UInt16
        let fakeIPv6: Data
        let queuedAt: TimeInterval
    }

    struct ReverseDNATv6Key: Hashable {
        let proto: UInt8
        let clientPort: UInt16
        let remoteIPv6: Data
        let remotePort: UInt16
    }

    /// Represents a double-hop TCP flow: iOS app <-> `l4Stack` (appFlowID) <-> `inTunnelStack` (exitFlowID) -> WARP -> Exit SOCKS5 VPS -> Target.
    final class DoubleHopFlow {
        enum Phase { case connecting, greetingSent, authSent, connectSent, established, closed }
        let appFlowID: UInt64
        let exitFlowID: UInt64
        let localPort: UInt16
        let tupleKey: String
        let targetHost: String?
        let targetIPv4: UInt32
        let targetPort: UInt16
        var phase: Phase = .connecting
        var rxNegotiationBuf = Data()
        var pendingFromApp = Data()
        var lastActive: TimeInterval

        init(appFlowID: UInt64, exitFlowID: UInt64, localPort: UInt16, tupleKey: String,
             targetHost: String?, targetIPv4: UInt32, targetPort: UInt16, now: TimeInterval) {
            self.appFlowID = appFlowID
            self.exitFlowID = exitFlowID
            self.localPort = localPort
            self.tupleKey = tupleKey
            self.targetHost = targetHost
            self.targetIPv4 = targetIPv4
            self.targetPort = targetPort
            self.lastActive = now
        }
    }

    /// Persistent RFC 7858 DNS-over-TLS session over `inTunnelStack` (port 853 inside WARP).
    /// Multiplexes concurrent A / AAAA queries by DNS `txID` over a single warm TLS 1.3 connection,
    /// eliminating per-query TCP + TLS handshakes and auto-closing after 60s of inactivity.
    final class InTunnelDoTSession {
        struct PendingQuery {
            let qname: String
            let qtype: UInt16
            let sentAt: TimeInterval
            let isExitProxyResolve: Bool
        }

        let localPort: UInt16
        let exitFlowID: UInt64
        let listener: NWListener
        var acceptedRaw: NWConnection?
        var tlsClient: NWConnection?
        var isTLSReady = false
        var pendingToTunnel = Data()
        var queuedQueries: [(txID: UInt16, payload: Data)] = []
        var inFlightByTxID: [UInt16: PendingQuery] = [:]
        var rxTLSBuf = Data()
        var lastActivity: TimeInterval
        var closed = false

        init(localPort: UInt16, exitFlowID: UInt64, listener: NWListener, now: TimeInterval) {
            self.localPort = localPort
            self.exitFlowID = exitFlowID
            self.listener = listener
            self.lastActivity = now
        }

        func cancel() {
            closed = true
            isTLSReady = false
            tlsClient?.cancel(); tlsClient = nil
            acceptedRaw?.cancel(); acceptedRaw = nil
            listener.cancel()
        }
    }

    // MARK: - 1 & 5. Persistent Multiplexed In-Tunnel DoT (RFC 7858 over WARP)

    func ensureInTunnelStackLocked() -> OpaquePointer? {
        if let st = inTunnelStack { return st }
        let st = dsvpn_l4_new(1280)
        inTunnelStack = st
        return st
    }

    func allocInTunnelPortLocked() -> UInt16 {
        for _ in 0..<256 {
            let p = nextInTunnelPort
            nextInTunnelPort = nextInTunnelPort >= 59999 ? 50000 : (nextInTunnelPort &+ 1)
            if !inTunnelLocalPorts.contains(p) {
                inTunnelLocalPorts.insert(p)
                return p
            }
        }
        return 0
    }

    func releaseInTunnelPortLocked(_ port: UInt16) {
        inTunnelLocalPorts.remove(port)
    }

    func warpLocalIPv4Locked() -> UInt32 {
        guard let account = currentAccount, let ip = Self.parseIPv4(account.ipv4) else {
            return 0xAC10_0002 // 172.16.0.2 default WARP client IP
        }
        return ip
    }

    /// Sends a DNS A/AAAA query over the persistent multiplexed in-tunnel DoT (853) TLS 1.3 connection.
    /// Reuses the existing warm session when available, or opens one transparently on demand.
    func startInTunnelDoTQueryLocked(
        qname: String,
        qtype: UInt16,
        isExitProxyResolve: Bool = false,
        handle: OpaquePointer,
        outgoing: inout [Data]
    ) -> Bool {
        let now = ProcessInfo.processInfo.systemUptime
        let session = ensurePersistentDoTSessionLocked(now: now)
        guard let session else { return false }

        // Avoid duplicate in-flight queries for the same (qtype, qname)
        if session.inFlightByTxID.values.contains(where: { $0.qname == qname && $0.qtype == qtype && now - $0.sentAt < 2.5 }) {
            return true
        }
        if session.inFlightByTxID.count >= 64 { return false }

        nextDoTTxID = nextDoTTxID &+ 1
        if nextDoTTxID == 0 { nextDoTTxID = 1 }
        let txID = nextDoTTxID
        guard let query = buildDNSQueryPayload(qname: qname, qtype: qtype, txID: txID) else { return false }

        var framed = Data(capacity: 2 + query.count)
        framed.append(UInt8((query.count >> 8) & 0xFF))
        framed.append(UInt8(query.count & 0xFF))
        framed.append(query)

        session.inFlightByTxID[txID] = InTunnelDoTSession.PendingQuery(
            qname: qname, qtype: qtype, sentAt: now, isExitProxyResolve: isExitProxyResolve
        )
        session.lastActivity = now

        if session.isTLSReady, let tlsConn = session.tlsClient {
            tlsConn.send(content: framed, completion: .contentProcessed { _ in })
        } else {
            session.queuedQueries.append((txID: txID, payload: framed))
        }
        pumpInTunnelStackLocked(handle: handle, outgoing: &outgoing)
        return true
    }

    private func ensurePersistentDoTSessionLocked(now: TimeInterval) -> InTunnelDoTSession? {
        if let existing = inTunnelDoTSession, !existing.closed {
            return existing
        }
        guard let dotIP = Self.parseIPv4(inTunnelDoTIP),
              let stack = ensureInTunnelStackLocked() else { return nil }
        let localPort = allocInTunnelPortLocked()
        guard localPort != 0 else { return nil }

        let warpIP = warpLocalIPv4Locked()
        let flowID = dsvpn_l4_connect_tcp(stack, warpIP, localPort, dotIP, inTunnelDoTPort)
        guard flowID != 0 else {
            releaseInTunnelPortLocked(localPort)
            return nil
        }

        guard let listener = try? NWListener(using: .tcp, on: .any) else {
            dsvpn_l4_tcp_abort(stack, flowID)
            releaseInTunnelPortLocked(localPort)
            return nil
        }

        let session = InTunnelDoTSession(localPort: localPort, exitFlowID: flowID, listener: listener, now: now)
        inTunnelDoTSession = session
        let sni = inTunnelDoTSNI

        listener.newConnectionHandler = { [weak self, weak session] rawConn in
            guard let self, let session, !session.closed else { rawConn.cancel(); return }
            session.acceptedRaw = rawConn
            rawConn.stateUpdateHandler = { [weak self, weak session] state in
                guard let self, let session else { return }
                if case .ready = state {
                    self.readRawFromDoTSessionLoopback(session: session, rawConn: rawConn)
                }
            }
            rawConn.start(queue: self.queue)
        }

        listener.stateUpdateHandler = { [weak self, weak session] state in
            guard let self, let session, !session.closed else { return }
            if case .ready = state, let port = listener.port {
                let tls = NWProtocolTLS.Options()
                sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, sni)
                sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trust, complete in
                    let ref = sec_trust_copy_ref(trust).takeRetainedValue()
                    let policy = SecPolicyCreateSSL(true, sni as CFString)
                    complete(SecTrustSetPolicies(ref, policy) == errSecSuccess && SecTrustEvaluateWithError(ref, nil))
                }, self.queue)
                let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
                let tlsConn = NWConnection(host: "127.0.0.1", port: port, using: params)
                session.tlsClient = tlsConn
                tlsConn.stateUpdateHandler = { [weak self, weak session] tlsState in
                    guard let self, let session, !session.closed else { return }
                    switch tlsState {
                    case .ready:
                        session.isTLSReady = true
                        session.lastActivity = ProcessInfo.processInfo.systemUptime
                        let queued = session.queuedQueries
                        session.queuedQueries.removeAll(keepingCapacity: true)
                        for item in queued {
                            tlsConn.send(content: item.payload, completion: .contentProcessed { _ in })
                        }
                        self.readDoTSessionResponsesLocked(session: session, tlsConn: tlsConn)
                    case .failed, .cancelled:
                        self.teardownPersistentDoTSessionLocked(fallbackPending: true)
                    default:
                        break
                    }
                }
                tlsConn.start(queue: self.queue)
            } else if case .failed = state {
                self.teardownPersistentDoTSessionLocked(fallbackPending: true)
            }
        }
        listener.start(queue: queue)
        return session
    }

    private func readRawFromDoTSessionLoopback(session: InTunnelDoTSession, rawConn: NWConnection) {
        rawConn.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { [weak self, weak session] data, _, isComplete, error in
            guard let self, let session, !session.closed else { return }
            if let data, !data.isEmpty {
                session.pendingToTunnel.append(data)
                if let handle = self.handle, let udp = self.udpSession {
                    var toNet: [Data] = []
                    self.pumpInTunnelStackLocked(handle: handle, outgoing: &toNet)
                    if !toNet.isEmpty { self.sendNetworkDatagrams(toNet, via: udp) }
                }
            }
            if isComplete || error != nil { return }
            self.readRawFromDoTSessionLoopback(session: session, rawConn: rawConn)
        }
    }

    private func readDoTSessionResponsesLocked(session: InTunnelDoTSession, tlsConn: NWConnection) {
        tlsConn.receive(minimumIncompleteLength: 2, maximumLength: 8192) { [weak self, weak session] data, _, isComplete, error in
            guard let self, let session, !session.closed else { return }
            if let data, !data.isEmpty {
                session.rxTLSBuf.append(data)
                session.lastActivity = ProcessInfo.processInfo.systemUptime
                self.drainDoTResponseFramesLocked(session: session)
            }
            if isComplete || error != nil {
                self.teardownPersistentDoTSessionLocked(fallbackPending: true)
                return
            }
            self.readDoTSessionResponsesLocked(session: session, tlsConn: tlsConn)
        }
    }

    private func drainDoTResponseFramesLocked(session: InTunnelDoTSession) {
        var toNetwork: [Data] = []
        while session.rxTLSBuf.count >= 2 {
            let expected = (Int(session.rxTLSBuf[0]) << 8) | Int(session.rxTLSBuf[1])
            guard expected >= 12 else {
                teardownPersistentDoTSessionLocked(fallbackPending: true)
                return
            }
            guard session.rxTLSBuf.count >= 2 + expected else { break }
            let dnsPayload = Data(session.rxTLSBuf[2..<(2 + expected)])
            session.rxTLSBuf.removeFirst(2 + expected)

            let txID = (UInt16(dnsPayload[0]) << 8) | UInt16(dnsPayload[1])
            guard let pending = session.inFlightByTxID.removeValue(forKey: txID) else { continue }
            if pending.isExitProxyResolve {
                if let realIP = Self.firstARecordIPv4(from: dnsPayload) {
                    resolvedExitProxyIPv4 = realIP
                    exitProxyResolvedExpiresAt = ProcessInfo.processInfo.systemUptime + 300
                }
                continue
            }
            guard running, let handle else { continue }
            if pending.qtype == 1 {
                if let realIP = Self.firstARecordIPv4(from: dnsPayload) {
                    completeProxyDNSResolutionLocked(qname: pending.qname, realIP: realIP, handle: handle, toNetwork: &toNetwork)
                } else {
                    pendingProxyDNAT.removeValue(forKey: pending.qname)
                }
            } else if pending.qtype == 28 {
                if let realV6 = Self.firstAAAARecordIPv6(from: dnsPayload) {
                    completeProxyDNSv6ResolutionLocked(qname: pending.qname, realIPv6: realV6, handle: handle, toNetwork: &toNetwork)
                } else {
                    pendingProxyDNATv6.removeValue(forKey: pending.qname)
                }
            }
        }
        if !toNetwork.isEmpty, let udp = udpSession {
            sendNetworkDatagrams(toNetwork, via: udp)
        }
    }

    func teardownPersistentDoTSessionLocked(fallbackPending: Bool) {
        guard let session = inTunnelDoTSession else { return }
        inTunnelDoTSession = nil
        let orphaned = Array(session.inFlightByTxID.values)
        session.inFlightByTxID.removeAll(keepingCapacity: true)
        session.cancel()
        if let st = inTunnelStack { dsvpn_l4_tcp_abort(st, session.exitFlowID) }
        releaseInTunnelPortLocked(session.localPort)

        guard fallbackPending, let handle, let udp = udpSession else { return }
        var toNet: [Data] = []
        for q in orphaned where !q.isExitProxyResolve {
            if privacyMode != .strict, q.qtype == 1, pendingProxyDNAT[q.qname] != nil {
                enqueueInTunnelProxyDNSLocked(qname: q.qname, handle: handle, outgoing: &toNet)
            } else if q.qtype == 1 {
                pendingProxyDNAT.removeValue(forKey: q.qname)
            } else {
                pendingProxyDNATv6.removeValue(forKey: q.qname)
            }
        }
        if !toNet.isEmpty { sendNetworkDatagrams(toNet, via: udp) }
    }

    /// Resolves `exitProxyHost` when configured as a domain name (DDNS / FQDN) via DoH or in-tunnel DoT.
    func ensureExitProxyHostResolvedLocked(handle: OpaquePointer, outgoing: inout [Data]) -> UInt32? {
        guard exitProxyEnabled, !exitProxyHost.isEmpty else { return nil }
        if let literal = Self.parseIPv4(exitProxyHost) {
            resolvedExitProxyIPv4 = literal
            return literal
        }
        let now = ProcessInfo.processInfo.systemUptime
        if let cached = resolvedExitProxyIPv4, now < exitProxyResolvedExpiresAt {
            return cached
        }
        // Trigger background resolution (DoH first if available, else in-tunnel DoT)
        if now - exitProxyLastResolveAttemptAt >= 3.0 {
            exitProxyLastResolveAttemptAt = now
            let host = exitProxyHost
            if let dohURL = proxyDoHURL, now >= proxyDoHCooldownUntil,
               let queryPayload = buildDNSQueryPayload(qname: host, qtype: 1, txID: 0) {
                var req = URLRequest(url: dohURL)
                req.httpMethod = "POST"
                req.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
                req.setValue("application/dns-message", forHTTPHeaderField: "Accept")
                req.httpBody = queryPayload
                let session = ensureDoHSessionLocked()
                session.dataTask(with: req) { [weak self] data, response, error in
                    guard let self else { return }
                    let ok = error == nil && (response as? HTTPURLResponse)?.statusCode == 200
                    let ip = ok ? data.flatMap { Self.firstARecordIPv4(from: $0) } : nil
                    self.queue.async {
                        if let ip {
                            self.resolvedExitProxyIPv4 = ip
                            self.exitProxyResolvedExpiresAt = ProcessInfo.processInfo.systemUptime + 300
                        } else if let handle = self.handle, let udp = self.udpSession {
                            var toNet: [Data] = []
                            _ = self.startInTunnelDoTQueryLocked(qname: host, qtype: 1, isExitProxyResolve: true, handle: handle, outgoing: &toNet)
                            if !toNet.isEmpty { self.sendNetworkDatagrams(toNet, via: udp) }
                        }
                    }
                }.resume()
            } else {
                _ = startInTunnelDoTQueryLocked(qname: host, qtype: 1, isExitProxyResolve: true, handle: handle, outgoing: &outgoing)
            }
        }
        return resolvedExitProxyIPv4
    }

    // MARK: - 2 & 3. Dynamic SNI Steering (TCP TLS/HTTP + UDP 443 QUIC Initial)

    func evaluateSNISniffLocked(packet: Data, filter: L3PacketFilterRuntime) -> SNISniffDecision {
        guard packet.count >= 28, (packet[0] >> 4) == 4 else { return .allow }
        let ihl = Int(packet[0] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 8 else { return .allow }
        let proto = packet[9]
        guard proto == 6 || proto == 17 else { return .allow }

        let srcIP = (UInt32(packet[12]) << 24) | (UInt32(packet[13]) << 16) | (UInt32(packet[14]) << 8) | UInt32(packet[15])
        let dstIP = (UInt32(packet[16]) << 24) | (UInt32(packet[17]) << 16) | (UInt32(packet[18]) << 8) | UInt32(packet[19])
        let srcPort = (UInt16(packet[ihl]) << 8) | UInt16(packet[ihl + 1])
        let dstPort = (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])

        let payloadOffset: Int
        let isTCP: Bool
        if proto == 6 {
            guard packet.count >= ihl + 20 else { return .allow }
            let tcpHdrLen = Int(packet[ihl + 12] >> 4) * 4
            payloadOffset = ihl + tcpHdrLen
            guard tcpHdrLen >= 20, payloadOffset < packet.count else { return .allow }
            isTCP = true
        } else {
            guard dstPort == 443 || dstPort == 8443 else { return .allow }
            payloadOffset = ihl + 8
            guard packet.count - payloadOffset >= 64 else { return .allow }
            isTCP = false
        }

        let key = "\(proto):\(srcIP):\(srcPort):\(dstIP):\(dstPort)"
        if sniCheckedFlows.contains(key) { return .allow }
        if sniCheckedFlows.count >= 512 { sniCheckedFlows.removeAll(keepingCapacity: true) }
        sniCheckedFlows.insert(key)

        var hostBuf = [UInt8](repeating: 0, count: 256)
        let hostLen = packet.withUnsafeBytes { buf -> Int in
            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return 0 }
            let ptr = base.advanced(by: payloadOffset)
            let len = packet.count - payloadOffset
            if isTCP {
                return dsvpn_l4_sniff_host(ptr, len, &hostBuf, hostBuf.count)
            } else {
                return dsvpn_l4_sniff_quic_sni(ptr, len, &hostBuf, hostBuf.count)
            }
        }
        guard hostLen > 0, let sniffedHost = String(bytes: hostBuf.prefix(hostLen), encoding: .utf8) else { return .allow }
        guard let match = filter.matchDomainForSNI(sniffedHost) else { return .allow }

        let protoLabel = isTCP ? "TCP" : "QUIC"
        switch match.action {
        case .reject:
            filter.recordExternalEvent(
                proto: protoLabel, host: sniffedHost, port: dstPort, ip: Self.ipString(dstIP),
                action: .reject, detail: "SNI-\(match.kind)", bytes: UInt64(packet.count),
                note: isTCP ? "SNI 嗅探已拦截" : "QUIC SNI 已拦截"
            )
            return .reject(isTCP: isTCP)
        case .direct:
            filter.learnDirectIP(dstIP)
            filter.recordExternalEvent(
                proto: protoLabel, host: sniffedHost, port: dstPort, ip: Self.ipString(dstIP),
                action: .direct, detail: "SNI-\(match.kind)", bytes: UInt64(packet.count),
                note: isTCP ? "SNI 纠偏直连" : "QUIC SNI 纠偏直连"
            )
            if !isTCP {
                return .steerDirectUDP(host: sniffedHost, dstIP: dstIP, dstPort: dstPort, ihl: ihl)
            }
            return .allow
        case .proxy:
            return .allow
        }
    }

    // MARK: - 4. In-Tunnel Double-Hop Exit SOCKS5 Proxy (WARP -> Self-Hosted Exit VPS)
}

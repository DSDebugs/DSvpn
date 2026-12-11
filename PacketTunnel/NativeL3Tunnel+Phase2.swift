import Darwin
import DSVPNL3
import Foundation
import Network
import NetworkExtension
import Security

// MARK: - Phase 2 & 3 Engines: Persistent Multiplexed In-Tunnel DoT, QUIC+TCP SNI Steering, Double-Hop SOCKS5 (IP & Domain), IPv6 FakeIP L4

extension NativeL3Tunnel {
    private static let dotVerifyQueue = DispatchQueue(label: "\(AppIdentity.effectiveBundleID).dot.trust-verify", qos: .userInitiated)


    enum SNISniffDecision {
        case allow
        case reject(isTCP: Bool)
        case steerDirectUDP(host: String, dstIP: UInt32, dstPort: UInt16, ihl: Int)
        case steerProxy(host: String, dstIP: UInt32)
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


    /// Persistent RFC 7858 DNS-over-TLS session over `inTunnelStack` (port 853 inside WARP).
    /// Multiplexes concurrent A / AAAA queries by DNS `txID` over a single warm TLS 1.3 connection,
    /// eliminating per-query TCP + TLS handshakes and auto-closing after 60s of inactivity.
    final class InTunnelDoTSession {
        struct PendingQuery {
            let qname: String
            let qtype: UInt16
            let sentAt: TimeInterval
        }

        let localPort: UInt16
        let exitFlowID: UInt64
        let listener: NWListener
        var acceptedRaw: NWConnection?
        var tlsClient: NWConnection?
        var isTLSReady = false
        var pendingToTunnel = Data()
        var pendingFromTunnel = Data()
        var queuedQueries: [(txID: UInt16, payload: Data)] = []
        var inFlightByTxID: [UInt16: PendingQuery] = [:]
        var rxTLSBuf = Data()
        var lastActivity: TimeInterval
        var handshakeTimer: DispatchSourceTimer?
        var closed = false

        init(localPort: UInt16, exitFlowID: UInt64, listener: NWListener, now: TimeInterval) {
            self.localPort = localPort
            self.exitFlowID = exitFlowID
            self.listener = listener
            self.lastActivity = now
        }

        func stopHandshakeTimer() {
            handshakeTimer?.cancel()
            handshakeTimer = nil
        }

        func cancel() {
            closed = true
            isTLSReady = false
            stopHandshakeTimer()
            tlsClient?.cancel(); tlsClient = nil
            acceptedRaw?.cancel(); acceptedRaw = nil
            listener.cancel()
        }
    }

    // MARK: - 1 & 5. Persistent Multiplexed In-Tunnel DoT (RFC 7858 over WARP)

    func ensureInTunnelStackLocked() -> OpaquePointer? {
        if let st = inTunnelStack { return st }
        let st = dsvpn_l4_new(currentMTU)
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
            qname: qname, qtype: qtype, sentAt: now
        )
        session.lastActivity = now

        if session.isTLSReady, let tlsConn = session.tlsClient {
            tlsConn.send(content: framed, completion: .contentProcessed { [weak self, weak session] err in
                guard err != nil, let self, let session, !session.closed else { return }
                self.queue.async {
                    if self.inTunnelDoTSession === session {
                        self.teardownPersistentDoTSessionLocked(fallbackPending: true)
                    }
                }
            })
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

        let listenerParams = NWParameters.tcp
        listenerParams.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        guard let listener = try? NWListener(using: listenerParams) else {
            dsvpn_l4_tcp_abort(stack, flowID)
            releaseInTunnelPortLocked(localPort)
            return nil
        }

        let session = InTunnelDoTSession(localPort: localPort, exitFlowID: flowID, listener: listener, now: now)
        inTunnelDoTSession = session
        let sni = inTunnelDoTSNI

        listener.newConnectionHandler = { [weak self, weak session] rawConn in
            guard let self, let session, !session.closed, session.acceptedRaw == nil else { rawConn.cancel(); return }
            session.acceptedRaw = rawConn
            session.listener.cancel()
            rawConn.stateUpdateHandler = { [weak self, weak session] state in
                guard let self, let session, !session.closed else { return }
                switch state {
                case .ready:
                    if !session.pendingFromTunnel.isEmpty {
                        let buffered = session.pendingFromTunnel
                        session.pendingFromTunnel.removeAll(keepingCapacity: true)
                        rawConn.send(content: buffered, completion: .contentProcessed { [weak self, weak session] err in
                            guard err != nil, let self, let session, !session.closed else { return }
                            self.queue.async {
                                if self.inTunnelDoTSession === session {
                                    self.teardownPersistentDoTSessionLocked(fallbackPending: true)
                                }
                            }
                        })
                    }
                    self.readRawFromDoTSessionLoopback(session: session, rawConn: rawConn)
                case .failed, .cancelled:
                    if self.inTunnelDoTSession === session {
                        self.teardownPersistentDoTSessionLocked(fallbackPending: true)
                    }
                default:
                    break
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
                    guard SecTrustSetPolicies(ref, policy) == errSecSuccess else {
                        complete(false)
                        return
                    }
                    _ = SecTrustSetNetworkFetchAllowed(ref, false)
                    let status = SecTrustEvaluateAsyncWithError(ref, Self.dotVerifyQueue) { _, result, _ in
                        complete(result)
                    }
                    if status != errSecSuccess {
                        complete(false)
                    }
                }, Self.dotVerifyQueue)
                let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
                let tlsConn = NWConnection(host: "127.0.0.1", port: port, using: params)
                session.tlsClient = tlsConn
                tlsConn.stateUpdateHandler = { [weak self, weak session] tlsState in
                    guard let self, let session, !session.closed else { return }
                    switch tlsState {
                    case .ready:
                        session.isTLSReady = true
                        session.stopHandshakeTimer()
                        session.lastActivity = ProcessInfo.processInfo.systemUptime
                        let queued = session.queuedQueries
                        session.queuedQueries.removeAll(keepingCapacity: true)
                        for item in queued {
                            tlsConn.send(content: item.payload, completion: .contentProcessed { [weak self, weak session] err in
                                guard err != nil, let self, let session, !session.closed else { return }
                                self.queue.async {
                                    if self.inTunnelDoTSession === session {
                                        self.teardownPersistentDoTSessionLocked(fallbackPending: true)
                                    }
                                }
                            })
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
        // Short-lived 30ms handshake pump eliminates 250ms timer jitter during cold-start DoT TLS 1.3 handshake.
        let hsTimer = DispatchSource.makeTimerSource(queue: queue)
        hsTimer.schedule(deadline: .now() + .milliseconds(30), repeating: .milliseconds(30), leeway: .milliseconds(5))
        hsTimer.setEventHandler { [weak self, weak session] in
            guard let self, let session, !session.closed, !session.isTLSReady else {
                session?.stopHandshakeTimer()
                return
            }
            if let handle = self.handle, let udp = self.udpSession {
                var toNet: [Data] = []
                self.pumpInTunnelStackLocked(handle: handle, outgoing: &toNet)
                if !toNet.isEmpty { self.sendNetworkDatagrams(toNet, via: udp) }
            }
        }
        hsTimer.resume()
        session.handshakeTimer = hsTimer
        listener.start(queue: queue)
        return session
    }

    private func readRawFromDoTSessionLoopback(session: InTunnelDoTSession, rawConn: NWConnection) {
        rawConn.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { [weak self, weak session] data, _, isComplete, error in
            autoreleasepool {
            guard let self, let session, !session.closed else { return }
            if let data, !data.isEmpty {
                guard session.pendingToTunnel.count + data.count <= 131_072 else {
                    self.teardownPersistentDoTSessionLocked(fallbackPending: true)
                    return
                }
                session.pendingToTunnel.append(data)
                if let handle = self.handle, let udp = self.udpSession {
                    var toNet: [Data] = []
                    self.pumpInTunnelStackLocked(handle: handle, outgoing: &toNet)
                    if !toNet.isEmpty { self.sendNetworkDatagrams(toNet, via: udp) }
                }
            }
            if isComplete || error != nil {
                if self.inTunnelDoTSession === session {
                    self.teardownPersistentDoTSessionLocked(fallbackPending: true)
                }
                return
            }
            self.readRawFromDoTSessionLoopback(session: session, rawConn: rawConn)
            }
        }
    }

    private func readDoTSessionResponsesLocked(session: InTunnelDoTSession, tlsConn: NWConnection) {
        tlsConn.receive(minimumIncompleteLength: 2, maximumLength: 8192) { [weak self, weak session] data, _, isComplete, error in
            autoreleasepool {
            guard let self, let session, !session.closed else { return }
            if let data, !data.isEmpty {
                guard session.rxTLSBuf.count + data.count <= 131_072 else {
                    self.teardownPersistentDoTSessionLocked(fallbackPending: true)
                    return
                }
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
    }

    private func drainDoTResponseFramesLocked(session: InTunnelDoTSession) {
        var toNetwork: [Data] = []
        while session.rxTLSBuf.count >= 2 {
            let base = session.rxTLSBuf.startIndex
            let expected = (Int(session.rxTLSBuf[base]) << 8) | Int(session.rxTLSBuf[base + 1])
            guard expected >= 12 else {
                teardownPersistentDoTSessionLocked(fallbackPending: true)
                return
            }
            guard session.rxTLSBuf.count >= 2 + expected else { break }
            let dnsPayload = Data(session.rxTLSBuf[(base + 2)..<(base + 2 + expected)])
            session.rxTLSBuf.removeFirst(2 + expected)
            if session.rxTLSBuf.isEmpty {
                session.rxTLSBuf = Data()
            } else {
                session.rxTLSBuf = Data(session.rxTLSBuf)
            }

            let txID = (UInt16(dnsPayload[0]) << 8) | UInt16(dnsPayload[1])
            guard let pending = session.inFlightByTxID.removeValue(forKey: txID) else { continue }
            guard running, let handle else { continue }
            if pending.qtype == 1 {
                if let realIP = Self.firstARecordIPv4(from: dnsPayload) {
                    completeProxyDNSResolutionLocked(qname: pending.qname, realIP: realIP, handle: handle, toNetwork: &toNetwork)
                } else if let dropped = pendingProxyDNAT.removeValue(forKey: pending.qname) {
                    sendRSTsForDroppedPendingDNATLocked(dropped)
                }
            } else if pending.qtype == 28 {
                if let realV6 = Self.firstAAAARecordIPv6(from: dnsPayload) {
                    completeProxyDNSv6ResolutionLocked(qname: pending.qname, realIPv6: realV6, handle: handle, toNetwork: &toNetwork)
                } else if let dropped = pendingProxyDNATv6.removeValue(forKey: pending.qname) {
                    sendRSTsForDroppedPendingDNATv6Locked(dropped)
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
        for q in orphaned {
            if q.qtype == 1, pendingProxyDNAT[q.qname] != nil {
                enqueueInTunnelProxyDNSLocked(qname: q.qname, qtype: 1, handle: handle, outgoing: &toNet)
            } else if q.qtype == 28, pendingProxyDNATv6[q.qname] != nil {
                enqueueInTunnelProxyDNSLocked(qname: q.qname, qtype: 28, handle: handle, outgoing: &toNet)
            } else if q.qtype == 1 {
                if let dropped = pendingProxyDNAT.removeValue(forKey: q.qname) {
                    sendRSTsForDroppedPendingDNATLocked(dropped)
                }
            } else {
                if let dropped = pendingProxyDNATv6.removeValue(forKey: q.qname) {
                    sendRSTsForDroppedPendingDNATv6Locked(dropped)
                }
            }
        }
        if !toNet.isEmpty { sendNetworkDatagrams(toNet, via: udp) }
    }


    // MARK: - 2 & 3. Dynamic SNI Steering (TCP TLS/HTTP + UDP 443 QUIC Initial)

    func evaluateSNISniffLocked(packet: Data, filter: L3PacketFilterRuntime) -> SNISniffDecision {
        guard !packet.isEmpty else { return .allow }
        let ipVersion = packet[0] >> 4
        let l4Offset: Int
        let proto: UInt8
        let keyPrefix: String
        let dstIPv4: UInt32?
        let dstIPDisplay: String

        if ipVersion == 4 {
            guard packet.count >= 28 else { return .allow }
            let ihl = Int(packet[0] & 0x0F) * 4
            guard ihl >= 20, packet.count >= ihl + 8 else { return .allow }
            proto = packet[9]
            guard proto == 6 || proto == 17 else { return .allow }
            l4Offset = ihl
            let srcIP = (UInt32(packet[12]) << 24) | (UInt32(packet[13]) << 16) | (UInt32(packet[14]) << 8) | UInt32(packet[15])
            let dstIP = (UInt32(packet[16]) << 24) | (UInt32(packet[17]) << 16) | (UInt32(packet[18]) << 8) | UInt32(packet[19])
            dstIPv4 = dstIP
            keyPrefix = "v4:\(proto):\(srcIP):\(dstIP)"
            dstIPDisplay = Self.ipString(dstIP)
        } else if ipVersion == 6 {
            guard packet.count >= 48 else { return .allow }
            proto = packet[6]
            guard proto == 6 || proto == 17 else { return .allow }
            l4Offset = 40
            dstIPv4 = nil
            let srcHex = packet[8..<24].map { String(format: "%02x", $0) }.joined()
            let dstBytes = Data(packet[24..<40])
            keyPrefix = "v6:\(proto):\(srcHex):\(dstBytes.map { String(format: "%02x", $0) }.joined())"
            dstIPDisplay = Self.ipv6String(dstBytes)
        } else {
            return .allow
        }

        let srcPort = (UInt16(packet[l4Offset]) << 8) | UInt16(packet[l4Offset + 1])
        let dstPort = (UInt16(packet[l4Offset + 2]) << 8) | UInt16(packet[l4Offset + 3])

        let payloadOffset: Int
        let isTCP: Bool
        var tcpSeq: UInt32 = 0
        if proto == 6 {
            guard packet.count >= l4Offset + 20 else { return .allow }
            let tcpHdrLen = Int(packet[l4Offset + 12] >> 4) * 4
            payloadOffset = l4Offset + tcpHdrLen
            guard tcpHdrLen >= 20, payloadOffset < packet.count else { return .allow }
            tcpSeq = (UInt32(packet[l4Offset + 4]) << 24)
                | (UInt32(packet[l4Offset + 5]) << 16)
                | (UInt32(packet[l4Offset + 6]) << 8)
                | UInt32(packet[l4Offset + 7])
            isTCP = true
        } else {
            guard dstPort == 443 || dstPort == 8443 else { return .allow }
            payloadOffset = l4Offset + 8
            guard packet.count - payloadOffset >= 64 else { return .allow }
            isTCP = false
        }

        let key = "\(keyPrefix):\(srcPort):\(dstPort)"
        if sniCheckedFlows.contains(key) { return .allow }

        let now = ProcessInfo.processInfo.systemUptime
        var hostLen = 0
        var shouldMarkChecked = true

        if isTCP {
            let payloadLen = packet.count - payloadOffset
            if var pending = sniReassemblyTCP.removeValue(forKey: key) {
                let seqDelta = Int32(bitPattern: tcpSeq &- pending.nextSeq)
                if seqDelta > 0 {
                    pending.packets = 99
                } else {
                    let overlap = seqDelta < 0 ? Int(-seqDelta) : 0
                    if overlap < payloadLen {
                        let start = payloadOffset + overlap
                        let remaining = max(0, 4096 - pending.buf.count)
                        let take = min(remaining, payloadLen - overlap)
                        if take > 0 {
                            pending.buf.append(packet[start..<(start + take)])
                            pending.nextSeq &+= UInt32(take)
                        }
                        pending.packets += 1
                    }
                    hostLen = pending.buf.withUnsafeBytes { buf -> Int in
                        guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                        return sniHostScratch.withUnsafeMutableBufferPointer { hbuf in
                            dsvpn_l4_sniff_host(base, pending.buf.count, hbuf.baseAddress, hbuf.count)
                        }
                    }
                    let expectedEnd: Int = (pending.buf.count >= 5) ? (5 + ((Int(pending.buf[3]) << 8) | Int(pending.buf[4]))) : 0
                    if hostLen == 0 && pending.packets < 4 && pending.buf.count < 4096 && expectedEnd > pending.buf.count {
                        sniReassemblyTCP[key] = pending
                        shouldMarkChecked = false
                    }
                }
            } else {
                hostLen = packet.withUnsafeBytes { buf -> Int in
                    guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                    return sniHostScratch.withUnsafeMutableBufferPointer { hbuf in
                        dsvpn_l4_sniff_host(base.advanced(by: payloadOffset), payloadLen, hbuf.baseAddress, hbuf.count)
                    }
                }
                if hostLen == 0 && payloadLen >= 5 && packet[payloadOffset] == 0x16 && packet[payloadOffset + 1] == 0x03 {
                    let recordLen = (Int(packet[payloadOffset + 3]) << 8) | Int(packet[payloadOffset + 4])
                    if 5 + recordLen > payloadLen && recordLen <= 16_384 {
                        if sniReassemblyTCP.count >= 32,
                           let oldest = sniReassemblyTCP.min(by: { $0.value.createdAt < $1.value.createdAt })?.key {
                            sniReassemblyTCP.removeValue(forKey: oldest)
                        }
                        let take = min(4096, payloadLen)
                        sniReassemblyTCP[key] = (Data(packet[payloadOffset..<(payloadOffset + take)]), tcpSeq &+ UInt32(take), 1, now)
                        shouldMarkChecked = false
                    }
                }
            }
        } else {
            let payloadLen = packet.count - payloadOffset
            if var pending = sniReassemblyQUIC.removeValue(forKey: key) {
                pending.packets += 1
                var maxLen = pending.maxLen
                let rc = packet.withUnsafeBytes { buf -> Int in
                    guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                    return pending.buf.withUnsafeMutableBufferPointer { cbuf in
                        sniHostScratch.withUnsafeMutableBufferPointer { hbuf in
                            dsvpn_l4_quic_reassemble_sni(base.advanced(by: payloadOffset), payloadLen, cbuf.baseAddress, cbuf.count, &maxLen, hbuf.baseAddress, hbuf.count)
                        }
                    }
                }
                pending.maxLen = maxLen
                if rc > 0 {
                    hostLen = rc
                } else if rc == 0 && pending.packets < 3 && pending.maxLen < 4096 {
                    sniReassemblyQUIC[key] = pending
                    shouldMarkChecked = false
                }
            } else {
                let firstByte = packet[payloadOffset]
                if (firstByte & 0xC0) == 0xC0 {
                    var maxLen = 0
                    let rc = packet.withUnsafeBytes { buf -> Int in
                        guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                        return quicScratchBuf.withUnsafeMutableBufferPointer { cb in
                            sniHostScratch.withUnsafeMutableBufferPointer { hbuf in
                                dsvpn_l4_quic_reassemble_sni(base.advanced(by: payloadOffset), payloadLen, cb.baseAddress, cb.count, &maxLen, hbuf.baseAddress, hbuf.count)
                            }
                        }
                    }
                    if rc > 0 {
                        hostLen = rc
                    } else if rc == 0 && maxLen > 0 && maxLen < 4096 {
                        if sniReassemblyQUIC.count >= 32,
                           let oldest = sniReassemblyQUIC.min(by: { $0.value.createdAt < $1.value.createdAt })?.key {
                            sniReassemblyQUIC.removeValue(forKey: oldest)
                        }
                        sniReassemblyQUIC[key] = (quicScratchBuf, maxLen, 1, now)
                        shouldMarkChecked = false
                    }
                    if maxLen > 0 {
                        let clearLen = min(maxLen, quicScratchBuf.count)
                        quicScratchBuf.replaceSubrange(0..<clearLen, with: repeatElement(0, count: clearLen))
                    }
                }
            }
        }

        if shouldMarkChecked {
            markSNIFlowCheckedLocked(key)
        }
        guard hostLen > 0, let sniffedHost = String(bytes: sniHostScratch.prefix(hostLen), encoding: .utf8) else { return .allow }
        guard let match = filter.matchDomainForSNI(sniffedHost) else { return .allow }

        let protoLabel = isTCP ? "TCP" : "QUIC"
        switch match.action {
        case .reject:
            filter.recordExternalEvent(
                proto: protoLabel, host: sniffedHost, port: dstPort, ip: dstIPDisplay,
                action: .reject, detail: "SNI-\(match.kind)", bytes: UInt64(packet.count),
                note: isTCP ? "SNI 嗅探已拦截" : "QUIC SNI 已拦截"
            )
            return .reject(isTCP: isTCP)
        case .direct:
            if let dstIP = dstIPv4 {
                filter.learnDirectIP(dstIP)
                filter.recordExternalEvent(
                    proto: protoLabel, host: sniffedHost, port: dstPort, ip: dstIPDisplay,
                    action: .direct, detail: "SNI-\(match.kind)", bytes: UInt64(packet.count),
                    note: isTCP ? "SNI 嗅探纠偏(后续直连)" : "QUIC SNI 纠偏直连"
                )
                if !isTCP {
                    return .steerDirectUDP(host: sniffedHost, dstIP: dstIP, dstPort: dstPort, ihl: l4Offset)
                }
            } else {
                filter.recordExternalEvent(
                    proto: protoLabel, host: sniffedHost, port: dstPort, ip: dstIPDisplay,
                    action: .direct, detail: "SNI-\(match.kind)", bytes: UInt64(packet.count),
                    note: isTCP ? "SNI 嗅探直连" : "QUIC SNI 直连"
                )
            }
            return .allow
        case .proxy:
            if let dstIP = dstIPv4 {
                filter.learnProxyIP(dstIP)
                return .steerProxy(host: sniffedHost, dstIP: dstIP)
            }
            return .allow
        }
    }

    private func markSNIFlowCheckedLocked(_ key: String) {
        if sniCheckedFlows.count >= 512 {
            let dropCount = min(256, sniCheckedOrder.count)
            for oldKey in sniCheckedOrder.prefix(dropCount) {
                sniCheckedFlows.remove(oldKey)
            }
            sniCheckedOrder.removeFirst(dropCount)
            if sniCheckedFlows.count >= 512 {
                sniCheckedFlows.removeAll(keepingCapacity: true)
                sniCheckedOrder.removeAll(keepingCapacity: true)
            }
        }
        sniCheckedFlows.insert(key)
        sniCheckedOrder.append(key)
    }

    func flushExpiredSNIReassemblyLocked() {
        let now = ProcessInfo.processInfo.systemUptime
        if !sniReassemblyTCP.isEmpty {
            let expired = sniReassemblyTCP.compactMap { (k, v) in (now - v.createdAt >= 5.0) ? k : nil }
            for k in expired {
                sniReassemblyTCP.removeValue(forKey: k)
                markSNIFlowCheckedLocked(k)
            }
        }
        if !sniReassemblyQUIC.isEmpty {
            let expired = sniReassemblyQUIC.compactMap { (k, v) in (now - v.createdAt >= 5.0) ? k : nil }
            for k in expired {
                sniReassemblyQUIC.removeValue(forKey: k)
                markSNIFlowCheckedLocked(k)
            }
        }
    }
}

import Darwin
import DSVPNL3
import Foundation
import Network
import NetworkExtension
import os

// MARK: - In-Tunnel DoT & IPv6 FakeIP L4/DNAT

extension NativeL3Tunnel {
    func handleInTunnelTCPPacketLocked(_ packet: Data, handle: OpaquePointer, toNetwork: inout [Data]) -> Bool {
        guard !inTunnelLocalPorts.isEmpty, let stack = inTunnelStack else { return false }
        guard packet.count >= 40, (packet[0] >> 4) == 4, packet[9] == 6 else { return false }
        let ihl = Int(packet[0] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 20 else { return false }
        let dstPort = (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])
        guard inTunnelLocalPorts.contains(dstPort) else { return false }

        _ = packet.withUnsafeBytes { buf in
            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return Int32(-1) }
            return dsvpn_l4_ingest_packet(stack, base, buf.count)
        }
        pumpInTunnelStackLocked(handle: handle, outgoing: &toNetwork)
        return true
    }

    func pumpInTunnelStackLocked(handle: OpaquePointer, outgoing: inout [Data]) {
        guard let stack = inTunnelStack else { return }
        ensureL4ScratchLocked()
        let nowMs = Int64(ProcessInfo.processInfo.systemUptime * 1000)
        let now = ProcessInfo.processInfo.systemUptime
        _ = dsvpn_l4_poll(stack, nowMs)

        // 1. Pump persistent multiplexed In-Tunnel DoT session (60s idle timeout, 4s per-query timeout)
        if let session = inTunnelDoTSession, !session.closed {
            let idleTimeout = session.inFlightByTxID.isEmpty && (now - session.lastActivity > 60.0)
            let stuckQuery = session.inFlightByTxID.values.contains { now - $0.sentAt > 4.0 }
            let state = dsvpn_l4_tcp_state(stack, session.exitFlowID)
            if idleTimeout || stuckQuery || state <= 0 {
                teardownPersistentDoTSessionLocked(fallbackPending: stuckQuery || state <= 0)
            } else {
                if !session.pendingToTunnel.isEmpty {
                    let sent = session.pendingToTunnel.withUnsafeBytes { buf -> Int in
                        guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                        return dsvpn_l4_tcp_send(stack, session.exitFlowID, base, buf.count)
                    }
                    if sent > 0 {
                        session.pendingToTunnel.removeFirst(sent)
                        if session.pendingToTunnel.isEmpty {
                            session.pendingToTunnel = Data()
                        } else if session.pendingToTunnel.startIndex >= 4096 {
                            session.pendingToTunnel = Data(session.pendingToTunnel)
                        }
                    } else if sent < 0 {
                        teardownPersistentDoTSessionLocked(fallbackPending: true)
                        return
                    }
                }
                let n = l4Scratch.withUnsafeMutableBufferPointer { buf in
                    dsvpn_l4_tcp_recv(stack, session.exitFlowID, buf.baseAddress, buf.count)
                }
                if n > 0 {
                    let chunk = Data(l4Scratch.prefix(n))
                    if let rawConn = session.acceptedRaw {
                        rawConn.send(content: chunk, completion: .contentProcessed { [weak self, weak session] err in
                            guard err != nil, let self, let session, !session.closed else { return }
                            self.queue.async {
                                if self.inTunnelDoTSession === session {
                                    self.teardownPersistentDoTSessionLocked(fallbackPending: true)
                                }
                            }
                        })
                    } else if session.pendingFromTunnel.count + chunk.count <= 131_072 {
                        session.pendingFromTunnel.append(chunk)
                    } else {
                        teardownPersistentDoTSessionLocked(fallbackPending: true)
                    }
                } else if n == -2 || n == -1 {
                    teardownPersistentDoTSessionLocked(fallbackPending: true)
                }
            }
        }

        // 3. Encapsulate outbound in-tunnel IP packets into WARP
        _ = dsvpn_l4_poll(stack, nowMs)
        let cap = scratchOut.count
        while true {
            let n = l4Scratch.withUnsafeMutableBufferPointer { buf in
                dsvpn_l4_pop_packet(stack, buf.baseAddress, buf.count)
            }
            guard n > 0 else { break }
            let res = l4Scratch.withUnsafeBufferPointer { srcBuf -> DSVPNL3Result in
                guard let base = srcBuf.baseAddress else { return DSVPNL3Result(action: DSVPN_L3_ERR, len: 0) }
                return scratchOut.withUnsafeMutableBufferPointer { dstBuf in
                    dsvpn_l3_encapsulate(handle, base, n, dstBuf.baseAddress, cap)
                }
            }
            if res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 {
                outgoing.append(Data(scratchOut.prefix(res.len)))
            }
        }
    }


    func resetPhase2StateLocked(releaseCapacity: Bool = false) {
        let keep = !releaseCapacity
        teardownPersistentDoTSessionLocked(fallbackPending: false)
        if let st = inTunnelStack {
            dsvpn_l4_free(st)
            inTunnelStack = nil
        }
        inTunnelLocalPorts.removeAll(keepingCapacity: keep)
        proxyDNSv6Cache.removeAll(keepingCapacity: keep)
        pendingProxyDNATv6.removeAll(keepingCapacity: keep)
        proxyRevDNATv6.removeAll(keepingCapacity: keep)
        inFlightProxyDoHv6.removeAll(keepingCapacity: keep)
    }

    // MARK: - 5. IPv6 FakeIP L4 Direct TCP & Proxy IPv6 DNAT

    func handleDirectTCPv6Locked(
        host: String?,
        targetIPv6: Data,
        targetPort: UInt16,
        packet: Data,
        localReplies: inout [Data],
        localProtocols: inout [NSNumber]
    ) {
        guard running, let provider, let stack = l4Stack, packet.count >= 60, targetIPv6.count == 16 else { return }
        let srcV6 = Data(packet[8..<24])
        let srcPort = (UInt16(packet[40]) << 8) | UInt16(packet[41])
        let dstPort = (UInt16(packet[42]) << 8) | UInt16(packet[43])
        let tupleKey = "v6:\(srcV6.base64EncodedString()):\(srcPort):\(targetIPv6.base64EncodedString()):\(dstPort)"
        let now = ProcessInfo.processInfo.systemUptime

        if let existingID = directTCPTuples[tupleKey], let flow = directTCPFlows[existingID] {
            flow.lastActive = now
            let rc = packet.withUnsafeBytes { buf -> Int32 in
                guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                return dsvpn_l4_ingest_packet(stack, base, buf.count)
            }
            if rc == -2 {
                pollL4AndPumpLocked()
                let retryRC = packet.withUnsafeBytes { buf -> Int32 in
                    guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                    return dsvpn_l4_ingest_packet(stack, base, buf.count)
                }
                if retryRC != 0 && retryRC != -2 {
                    closeDirectTCPFlowLocked(flowID: existingID, abort: true)
                }
            } else if rc != 0 {
                closeDirectTCPFlowLocked(flowID: existingID, abort: true)
            }
            return
        }

        let flags = packet[53]
        guard (flags & 0x02) != 0 && (flags & 0x10) == 0 else {
            if let rst = L3PacketFilterRuntime.buildTCPRstResponse(request: packet) {
                localReplies.append(rst)
                localProtocols.append(Self.protoV6)
            }
            return
        }
        guard let host, !host.isEmpty else { return }
        while directTCPFlows.count >= Self.maxDirectTCPFlows,
              let oldest = directTCPFlows.min(by: { $0.value.lastActive < $1.value.lastActive })?.key {
            closeDirectTCPFlowLocked(flowID: oldest, abort: true)
        }

        // Use NEPacketTunnelProvider.createTCPConnection so iOS resolves `targetHost` via the physical
        // interface DNS instead of hitting utun FakeIP (eliminating NWConnection FakeIP self-loop).
        guard let targetHost = resolveDirectTargetHostLocked(host: host, preferIPv6: true, now: now) else {
            if let rst = L3PacketFilterRuntime.buildTCPRstResponse(request: packet) {
                localReplies.append(rst)
                localProtocols.append(Self.protoV6)
            }
            return
        }

        let flowID = targetIPv6.withUnsafeBytes { buf -> UInt64 in
            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return 0 }
            return dsvpn_l4_open_tcp_v6(stack, base, dstPort)
        }
        guard flowID != 0 else {
            if let rst = L3PacketFilterRuntime.buildTCPRstResponse(request: packet) {
                localReplies.append(rst)
                localProtocols.append(Self.protoV6)
            }
            return
        }
        let conn = provider.createTCPConnection(to: NWHostEndpoint(hostname: targetHost, port: "\(targetPort)"), enableTLS: false, tlsParameters: nil, delegate: nil)
        let flow = DirectTCPFlow(flowID: flowID, tupleKey: tupleKey, connection: conn, now: now)
        directTCPFlows[flowID] = flow
        directTCPTuples[tupleKey] = flowID

        let rc = packet.withUnsafeBytes { buf -> Int32 in
            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
            return dsvpn_l4_ingest_packet(stack, base, buf.count)
        }
        if rc != 0 {
            closeDirectTCPFlowLocked(flowID: flowID, abort: true)
            return
        }
        _ = dsvpn_l4_poll(stack, Int64(now * 1000))
        startDirectTCPReadLocked(flow: flow)
    }

    func resolveOrQueueProxyFakeIPv6Locked(
        qname: String,
        fakeIPv6: Data,
        proto: UInt8,
        srcPort: UInt16,
        dstPort: UInt16,
        packet: Data,
        handle: OpaquePointer,
        outgoing: inout [Data]
    ) -> Data? {
        let now = ProcessInfo.processInfo.systemUptime
        if let cached = proxyDNSv6Cache[qname], cached.expiresAt > now {
            return rewriteAndTrackProxyDNATv6Locked(packet: packet, proto: proto, srcPort: srcPort, dstPort: dstPort, fakeIPv6: fakeIPv6, realIPv6: cached.ip)
        }

        var list = pendingProxyDNATv6[qname] ?? []
        if list.count < 16 {
            list.append(PendingDNATv6Packet(packet: packet, proto: proto, srcPort: srcPort, dstPort: dstPort, fakeIPv6: fakeIPv6, queuedAt: now))
            if pendingProxyDNATv6[qname] == nil && pendingProxyDNATv6.count >= 64,
               let oldest = pendingProxyDNATv6.min(by: { ($0.value.first?.queuedAt ?? 0) < ($1.value.first?.queuedAt ?? 0) })?.key,
               let dropped = pendingProxyDNATv6.removeValue(forKey: oldest) {
                sendRSTsForDroppedPendingDNATv6Locked(dropped)
            }
            pendingProxyDNATv6[qname] = list
        }

        if privacyMode != .off {
            if startInTunnelDoTQueryLocked(qname: qname, qtype: 28, handle: handle, outgoing: &outgoing) {
                return nil
            }
            if privacyMode == .strict { return nil }
        }
        enqueueInTunnelProxyDNSLocked(qname: qname, qtype: 28, handle: handle, outgoing: &outgoing)
        return nil
    }

    func rewriteAndTrackProxyDNATv6Locked(
        packet: Data,
        proto: UInt8,
        srcPort: UInt16,
        dstPort: UInt16,
        fakeIPv6: Data,
        realIPv6: Data
    ) -> Data? {
        guard realIPv6.count == 16, fakeIPv6.count == 16 else { return nil }
        var copy = packet
        let rc = copy.withUnsafeMutableBytes { buf -> Int32 in
            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
            return realIPv6.withUnsafeBytes { dstBuf in
                guard let dstBase = dstBuf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                return dsvpn_l4_rewrite_ipv6(base, buf.count, nil, dstBase)
            }
        }
        guard rc == 0 else { return nil }
        let now = ProcessInfo.processInfo.systemUptime
        evictProxyRevDNATv6IfNeededLocked()
        proxyRevDNATv6[ReverseDNATv6Key(proto: proto, clientPort: srcPort, remoteIPv6: realIPv6, remotePort: dstPort)] = (fakeIPv6: fakeIPv6, lastUsed: now)
        return copy
    }

    func applyReverseProxyDNATv6Locked(_ packet: inout Data) {
        guard !proxyRevDNATv6.isEmpty, packet.count >= 44, (packet[0] >> 4) == 6 else { return }
        let proto = packet[6]
        if proto == 58 {
            // ICMPv6 Type 2 (Packet Too Big / PMTUD): rewrite embedded dst IPv6 back to FakeIPv6
            guard packet.count >= 96, packet[40] == 2, (packet[48] >> 4) == 6 else { return }
            let innerProto = packet[54]
            guard innerProto == 6 || innerProto == 17 else { return }
            let remoteV6 = Data(packet[72..<88])
            let clientPort = (UInt16(packet[88]) << 8) | UInt16(packet[89])
            let remotePort = (UInt16(packet[90]) << 8) | UInt16(packet[91])
            let revKey = ReverseDNATv6Key(proto: innerProto, clientPort: clientPort, remoteIPv6: remoteV6, remotePort: remotePort)
            guard let entry = proxyRevDNATv6[revKey] else { return }
            let fakeV6 = entry.fakeIPv6
            _ = packet.withUnsafeMutableBytes { buf in
                guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return Int32(-1) }
                return fakeV6.withUnsafeBytes { fBuf in
                    guard let fBase = fBuf.bindMemory(to: UInt8.self).baseAddress else { return Int32(-1) }
                    return dsvpn_l4_rewrite_icmp_v6_pmtud(base, buf.count, fBase)
                }
            }
            return
        }
        guard proto == 6 || proto == 17 else { return }
        let srcV6 = Data(packet[8..<24])
        let srcPort = (UInt16(packet[40]) << 8) | UInt16(packet[41])
        let dstPort = (UInt16(packet[42]) << 8) | UInt16(packet[43])
        let revKey = ReverseDNATv6Key(proto: proto, clientPort: dstPort, remoteIPv6: srcV6, remotePort: srcPort)
        guard let entry = proxyRevDNATv6[revKey] else { return }
        let fakeV6 = entry.fakeIPv6
        proxyRevDNATv6[revKey] = (fakeIPv6: fakeV6, lastUsed: ProcessInfo.processInfo.systemUptime)
        _ = packet.withUnsafeMutableBytes { buf in
            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return Int32(-1) }
            return fakeV6.withUnsafeBytes { srcBuf in
                guard let srcBase = srcBuf.bindMemory(to: UInt8.self).baseAddress else { return Int32(-1) }
                return dsvpn_l4_rewrite_ipv6(base, buf.count, srcBase, nil)
            }
        }
    }

    func evictProxyDNSv6CacheIfNeededLocked(now: TimeInterval) {
        guard proxyDNSv6Cache.count >= 512 else { return }
        proxyDNSv6Cache = proxyDNSv6Cache.filter { $0.value.expiresAt > now }
        guard proxyDNSv6Cache.count >= 512 else { return }
        let dropCount = max(1, proxyDNSv6Cache.count / 4)
        for key in proxyDNSv6Cache.sorted(by: { $0.value.expiresAt < $1.value.expiresAt }).prefix(dropCount).map(\.key) {
            proxyDNSv6Cache.removeValue(forKey: key)
        }
    }

    func evictProxyRevDNATv6IfNeededLocked() {
        guard proxyRevDNATv6.count >= 2048 else { return }
        let dropCount = max(1, proxyRevDNATv6.count / 4)
        for key in proxyRevDNATv6.sorted(by: { $0.value.lastUsed < $1.value.lastUsed }).prefix(dropCount).map(\.key) {
            proxyRevDNATv6.removeValue(forKey: key)
        }
    }

    func completeProxyDNSv6ResolutionLocked(qname: String, realIPv6: Data, handle: OpaquePointer, toNetwork: inout [Data]) {
        let now = ProcessInfo.processInfo.systemUptime
        evictProxyDNSv6CacheIfNeededLocked(now: now)
        proxyDNSv6Cache[qname] = (realIPv6, now + 120)
        if let queued = pendingProxyDNATv6.removeValue(forKey: qname) {
            let cap = scratchOut.count
            var flushedBytes: UInt64 = 0
            var flushedCount: UInt64 = 0
            for item in queued {
                guard let rewritten = rewriteAndTrackProxyDNATv6Locked(
                    packet: item.packet, proto: item.proto,
                    srcPort: item.srcPort, dstPort: item.dstPort,
                    fakeIPv6: item.fakeIPv6, realIPv6: realIPv6
                ) else { continue }
                let res = rewritten.withUnsafeBytes { srcBuf -> DSVPNL3Result in
                    guard let base = srcBuf.bindMemory(to: UInt8.self).baseAddress else { return DSVPNL3Result(action: DSVPN_L3_ERR, len: 0) }
                    return scratchOut.withUnsafeMutableBufferPointer { dstBuf in
                        dsvpn_l3_encapsulate(handle, base, rewritten.count, dstBuf.baseAddress, cap)
                    }
                }
                if res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 {
                    toNetwork.append(Data(scratchOut.prefix(res.len)))
                    flushedBytes &+= UInt64(rewritten.count)
                    flushedCount &+= 1
                }
            }
            if flushedCount > 0 {
                statsLock.withLock {
                    $0.tx &+= flushedBytes
                    $0.pIn &+= flushedCount
                    $0.tunTxPkts &+= flushedCount
                    $0.lastTx = now
                }
            }
        }
    }

    func buildDNSQueryPayload(qname: String, qtype: UInt16, txID: UInt16) -> Data? {
        var dns = Data([
            UInt8(txID >> 8), UInt8(txID & 0xFF),
            0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        ])
        for label in qname.split(separator: ".") {
            let utf8 = label.utf8
            guard utf8.count <= 63 else { return nil }
            dns.append(UInt8(utf8.count))
            dns.append(contentsOf: utf8)
        }
        dns.append(contentsOf: [0x00, UInt8(qtype >> 8), UInt8(qtype & 0xFF), 0x00, 0x01])
        return dns
    }

    static func firstAAAARecordIPv6(from dns: Data) -> Data? {
        guard dns.count >= 12 else { return nil }
        let qdCount = (Int(dns[4]) << 8) | Int(dns[5])
        let anCount = (Int(dns[6]) << 8) | Int(dns[7])
        guard anCount > 0 else { return nil }
        var pos = 12
        for _ in 0..<qdCount {
            while pos < dns.count {
                let len = Int(dns[pos])
                if len == 0 { pos += 1; break }
                if (len & 0xC0) == 0xC0 { pos += 2; break }
                pos += 1 + len
            }
            pos += 4
            guard pos <= dns.count else { return nil }
        }
        for _ in 0..<anCount {
            guard pos < dns.count else { break }
            if (dns[pos] & 0xC0) == 0xC0 {
                pos += 2
            } else {
                while pos < dns.count {
                    let len = Int(dns[pos])
                    if len == 0 { pos += 1; break }
                    pos += 1 + len
                }
            }
            guard pos + 10 <= dns.count else { break }
            let rtype = (UInt16(dns[pos]) << 8) | UInt16(dns[pos + 1])
            let rdlen = (Int(dns[pos + 8]) << 8) | Int(dns[pos + 9])
            pos += 10
            guard pos + rdlen <= dns.count else { break }
            if rtype == 28 && rdlen == 16 {
                return Data(dns[pos..<(pos + 16)])
            }
            pos += rdlen
        }
        return nil
    }
}

import Darwin
import DSVPNL3
import Foundation
import Network
import NetworkExtension
import os

// MARK: - Double-Hop SOCKS5 Exit Proxy & IPv6 FakeIP L4/DNAT

extension NativeL3Tunnel {
    func handleDoubleHopTCPLocked(
        targetHost: String?,
        targetIPv4: UInt32,
        targetPort: UInt16,
        packet: Data,
        ihl: Int,
        handle: OpaquePointer,
        outgoing: inout [Data]
    ) -> Bool {
        guard exitProxyEnabled, exitProxyPort > 0,
              let exitIP = ensureExitProxyHostResolvedLocked(handle: handle, outgoing: &outgoing) else { return false }
        guard packet.count >= ihl + 20 else { return false }
        if l4Stack == nil { l4Stack = dsvpn_l4_new(1280) }
        guard let appStack = l4Stack, let tunnelStack = ensureInTunnelStackLocked() else { return false }

        let srcIP = (UInt32(packet[12]) << 24) | (UInt32(packet[13]) << 16) | (UInt32(packet[14]) << 8) | UInt32(packet[15])
        let dstIP = (UInt32(packet[16]) << 24) | (UInt32(packet[17]) << 16) | (UInt32(packet[18]) << 8) | UInt32(packet[19])
        let srcPort = (UInt16(packet[ihl]) << 8) | UInt16(packet[ihl + 1])
        let dstPort = (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])
        let tupleKey = "dh:\(srcIP):\(srcPort):\(dstIP):\(dstPort)"

        if let existingID = doubleHopTuples[tupleKey], let flow = doubleHopFlows[existingID] {
            flow.lastActive = ProcessInfo.processInfo.systemUptime
            _ = packet.withUnsafeBytes { buf in
                guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return Int32(-1) }
                return dsvpn_l4_ingest_packet(appStack, base, buf.count)
            }
            pumpInTunnelStackLocked(handle: handle, outgoing: &outgoing)
            return true
        }

        let flags = packet[ihl + 13]
        guard (flags & 0x02) != 0 && (flags & 0x10) == 0 else { return false }
        guard doubleHopFlows.count < 128 else { return false }

        let localPort = allocInTunnelPortLocked()
        guard localPort != 0 else { return false }
        let appFlowID = dsvpn_l4_open_tcp(appStack, dstIP, dstPort)
        guard appFlowID != 0 else {
            releaseInTunnelPortLocked(localPort)
            return false
        }
        let warpIP = warpLocalIPv4Locked()
        let exitFlowID = dsvpn_l4_connect_tcp(tunnelStack, warpIP, localPort, exitIP, exitProxyPort)
        guard exitFlowID != 0 else {
            dsvpn_l4_tcp_abort(appStack, appFlowID)
            releaseInTunnelPortLocked(localPort)
            return false
        }

        let flow = DoubleHopFlow(
            appFlowID: appFlowID, exitFlowID: exitFlowID, localPort: localPort,
            tupleKey: tupleKey, targetHost: targetHost, targetIPv4: targetIPv4,
            targetPort: targetPort, now: ProcessInfo.processInfo.systemUptime
        )
        doubleHopFlows[appFlowID] = flow
        doubleHopTuples[tupleKey] = appFlowID

        _ = packet.withUnsafeBytes { buf in
            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return Int32(-1) }
            return dsvpn_l4_ingest_packet(appStack, base, buf.count)
        }
        pumpInTunnelStackLocked(handle: handle, outgoing: &outgoing)
        return true
    }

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
                    if sent > 0 { session.pendingToTunnel.removeFirst(sent) }
                }
                let n = l4Scratch.withUnsafeMutableBufferPointer { buf in
                    dsvpn_l4_tcp_recv(stack, session.exitFlowID, buf.baseAddress, buf.count)
                }
                if n > 0, let rawConn = session.acceptedRaw {
                    let chunk = Data(l4Scratch.prefix(n))
                    rawConn.send(content: chunk, completion: .contentProcessed { _ in })
                } else if n == -2 || n == -1 {
                    teardownPersistentDoTSessionLocked(fallbackPending: true)
                }
            }
        }

        // 2. Pump active Double-Hop SOCKS5 flows
        var deadDoubleHop: [UInt64] = []
        if let appStack = l4Stack {
            for (appID, flow) in doubleHopFlows {
                let exitState = dsvpn_l4_tcp_state(stack, flow.exitFlowID)
                let appState = dsvpn_l4_tcp_state(appStack, appID)
                if exitState <= 0 || appState <= 0 || now - flow.lastActive > 120 {
                    deadDoubleHop.append(appID)
                    continue
                }
                switch flow.phase {
                case .connecting:
                    if exitState == 2 {
                        let greeting: [UInt8] = exitProxyUsername.isEmpty ? [0x05, 0x01, 0x00] : [0x05, 0x02, 0x00, 0x02]
                        _ = greeting.withUnsafeBufferPointer { dsvpn_l4_tcp_send(stack, flow.exitFlowID, $0.baseAddress, $0.count) }
                        flow.phase = .greetingSent
                        flow.lastActive = now
                    }
                case .greetingSent:
                    let n = l4Scratch.withUnsafeMutableBufferPointer { dsvpn_l4_tcp_recv(stack, flow.exitFlowID, $0.baseAddress, $0.count) }
                    if n > 0 {
                        flow.rxNegotiationBuf.append(contentsOf: l4Scratch.prefix(n))
                        if flow.rxNegotiationBuf.count >= 2 {
                            let ver = flow.rxNegotiationBuf[0]
                            let method = flow.rxNegotiationBuf[1]
                            flow.rxNegotiationBuf.removeFirst(2)
                            if ver != 0x05 || method == 0xFF {
                                deadDoubleHop.append(appID)
                            } else if method == 0x02 {
                                let u = Array(exitProxyUsername.utf8.prefix(255))
                                let p = Array(exitProxyPassword.utf8.prefix(255))
                                var auth: [UInt8] = [0x01, UInt8(u.count)]
                                auth.append(contentsOf: u)
                                auth.append(UInt8(p.count))
                                auth.append(contentsOf: p)
                                _ = auth.withUnsafeBufferPointer { dsvpn_l4_tcp_send(stack, flow.exitFlowID, $0.baseAddress, $0.count) }
                                flow.phase = .authSent
                            } else {
                                sendSOCKS5ConnectLocked(stack: stack, flow: flow)
                            }
                            flow.lastActive = now
                        }
                    } else if n == -2 || n == -1 { deadDoubleHop.append(appID) }
                case .authSent:
                    let n = l4Scratch.withUnsafeMutableBufferPointer { dsvpn_l4_tcp_recv(stack, flow.exitFlowID, $0.baseAddress, $0.count) }
                    if n > 0 {
                        flow.rxNegotiationBuf.append(contentsOf: l4Scratch.prefix(n))
                        if flow.rxNegotiationBuf.count >= 2 {
                            let ok = flow.rxNegotiationBuf[1] == 0x00
                            flow.rxNegotiationBuf.removeFirst(2)
                            if ok { sendSOCKS5ConnectLocked(stack: stack, flow: flow) }
                            else { deadDoubleHop.append(appID) }
                            flow.lastActive = now
                        }
                    } else if n == -2 || n == -1 { deadDoubleHop.append(appID) }
                case .connectSent:
                    let n = l4Scratch.withUnsafeMutableBufferPointer { dsvpn_l4_tcp_recv(stack, flow.exitFlowID, $0.baseAddress, $0.count) }
                    if n > 0 {
                        flow.rxNegotiationBuf.append(contentsOf: l4Scratch.prefix(n))
                        if flow.rxNegotiationBuf.count >= 4 {
                            let rep = flow.rxNegotiationBuf[1]
                            let atyp = flow.rxNegotiationBuf[3]
                            let needed: Int
                            if atyp == 0x01 { needed = 10 }
                            else if atyp == 0x04 { needed = 22 }
                            else if atyp == 0x03 && flow.rxNegotiationBuf.count >= 5 { needed = 7 + Int(flow.rxNegotiationBuf[4]) }
                            else { needed = 9999 }
                            if rep != 0x00 {
                                deadDoubleHop.append(appID)
                            } else if flow.rxNegotiationBuf.count >= needed {
                                flow.rxNegotiationBuf.removeFirst(needed)
                                flow.phase = .established
                                flow.lastActive = now
                                if !flow.rxNegotiationBuf.isEmpty {
                                    let leftover = flow.rxNegotiationBuf
                                    flow.rxNegotiationBuf.removeAll(keepingCapacity: true)
                                    _ = leftover.withUnsafeBytes { buf in
                                        guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                                        return dsvpn_l4_tcp_send(appStack, appID, base, buf.count)
                                    }
                                }
                            }
                        }
                    } else if n == -2 || n == -1 { deadDoubleHop.append(appID) }
                case .established:
                    let fromApp = l4Scratch.withUnsafeMutableBufferPointer { dsvpn_l4_tcp_recv(appStack, appID, $0.baseAddress, $0.count) }
                    if fromApp > 0 {
                        flow.pendingFromApp.append(contentsOf: l4Scratch.prefix(fromApp))
                        flow.lastActive = now
                    } else if fromApp == -2 {
                        dsvpn_l4_tcp_close(stack, flow.exitFlowID)
                    }
                    if !flow.pendingFromApp.isEmpty {
                        let sent = flow.pendingFromApp.withUnsafeBytes { buf -> Int in
                            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                            return dsvpn_l4_tcp_send(stack, flow.exitFlowID, base, buf.count)
                        }
                        if sent > 0 { flow.pendingFromApp.removeFirst(sent) }
                    }
                    let fromExit = l4Scratch.withUnsafeMutableBufferPointer { dsvpn_l4_tcp_recv(stack, flow.exitFlowID, $0.baseAddress, $0.count) }
                    if fromExit > 0 {
                        _ = l4Scratch.withUnsafeBufferPointer { buf in
                            dsvpn_l4_tcp_send(appStack, appID, buf.baseAddress, fromExit)
                        }
                        flow.lastActive = now
                    } else if fromExit == -2 {
                        dsvpn_l4_tcp_close(appStack, appID)
                    }
                case .closed:
                    deadDoubleHop.append(appID)
                }
            }
            for appID in deadDoubleHop {
                if let flow = doubleHopFlows.removeValue(forKey: appID) {
                    doubleHopTuples.removeValue(forKey: flow.tupleKey)
                    dsvpn_l4_tcp_abort(appStack, appID)
                    dsvpn_l4_tcp_abort(stack, flow.exitFlowID)
                    releaseInTunnelPortLocked(flow.localPort)
                }
            }
            if !doubleHopFlows.isEmpty || !deadDoubleHop.isEmpty {
                pollL4AndPumpLocked()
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

    private func sendSOCKS5ConnectLocked(stack: OpaquePointer, flow: DoubleHopFlow) {
        var req: [UInt8] = [0x05, 0x01, 0x00]
        if let host = flow.targetHost, !host.isEmpty, host.utf8.count <= 255 {
            let utf8 = Array(host.utf8)
            req.append(0x03)
            req.append(UInt8(utf8.count))
            req.append(contentsOf: utf8)
        } else {
            req.append(0x01)
            req.append(UInt8((flow.targetIPv4 >> 24) & 0xFF))
            req.append(UInt8((flow.targetIPv4 >> 16) & 0xFF))
            req.append(UInt8((flow.targetIPv4 >> 8) & 0xFF))
            req.append(UInt8(flow.targetIPv4 & 0xFF))
        }
        req.append(UInt8((flow.targetPort >> 8) & 0xFF))
        req.append(UInt8(flow.targetPort & 0xFF))
        _ = req.withUnsafeBufferPointer { dsvpn_l4_tcp_send(stack, flow.exitFlowID, $0.baseAddress, $0.count) }
        flow.phase = .connectSent
    }

    func resetPhase2StateLocked() {
        teardownPersistentDoTSessionLocked(fallbackPending: false)
        if let st = inTunnelStack {
            for (_, flow) in doubleHopFlows { dsvpn_l4_tcp_abort(st, flow.exitFlowID) }
            dsvpn_l4_free(st)
            inTunnelStack = nil
        }
        if let appSt = l4Stack {
            for (appID, _) in doubleHopFlows { dsvpn_l4_tcp_abort(appSt, appID) }
        }
        doubleHopFlows.removeAll(keepingCapacity: true)
        doubleHopTuples.removeAll(keepingCapacity: true)
        inTunnelLocalPorts.removeAll(keepingCapacity: true)
        proxyDNSv6Cache.removeAll(keepingCapacity: true)
        pendingProxyDNATv6.removeAll(keepingCapacity: true)
        proxyRevDNATv6.removeAll(keepingCapacity: true)
        inFlightProxyDoHv6.removeAll(keepingCapacity: true)
    }

    // MARK: - 5. IPv6 FakeIP L4 Direct TCP & Proxy IPv6 DNAT

    func handleDirectTCPv6Locked(
        host: String?,
        targetIPv6: Data,
        targetPort: UInt16,
        packet: Data
    ) {
        guard let stack = l4Stack, packet.count >= 60, targetIPv6.count == 16 else { return }
        let srcV6 = Data(packet[8..<24])
        let srcPort = (UInt16(packet[40]) << 8) | UInt16(packet[41])
        let dstPort = (UInt16(packet[42]) << 8) | UInt16(packet[43])
        let tupleKey = "v6:\(srcV6.base64EncodedString()):\(srcPort):\(targetIPv6.base64EncodedString()):\(dstPort)"

        if let existingID = directTCPTuples[tupleKey], let flow = directTCPFlows[existingID] {
            flow.lastActive = ProcessInfo.processInfo.systemUptime
            _ = packet.withUnsafeBytes { buf in
                guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return Int32(-1) }
                return dsvpn_l4_ingest_packet(stack, base, buf.count)
            }
            return
        }

        let flags = packet[53]
        guard (flags & 0x02) != 0 && (flags & 0x10) == 0 else { return }
        guard directTCPFlows.count < 200, let targetHost = host, !targetHost.isEmpty,
              let nwPort = NWEndpoint.Port(rawValue: targetPort) else { return }

        let flowID = targetIPv6.withUnsafeBytes { buf -> UInt64 in
            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return 0 }
            return dsvpn_l4_open_tcp_v6(stack, base, dstPort)
        }
        guard flowID != 0 else { return }

        let params = NWParameters.tcp
        params.prohibitInterfaceTypes = [.other]
        let conn = NWConnection(host: NWEndpoint.Host(targetHost), port: nwPort, using: params)
        let flow = DirectTCPFlow(flowID: flowID, tupleKey: tupleKey, connection: conn, now: ProcessInfo.processInfo.systemUptime)
        directTCPFlows[flowID] = flow
        directTCPTuples[tupleKey] = flowID

        conn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            self.queue.async {
                guard let f = self.directTCPFlows[flowID] else { return }
                switch state {
                case .ready:
                    f.isRemoteReady = true
                    self.startDirectTCPReadLocked(flowID: flowID, connection: conn)
                    self.pollL4AndPumpLocked()
                case .failed, .cancelled:
                    self.closeDirectTCPFlowLocked(flowID: flowID, abort: true)
                default:
                    break
                }
            }
        }
        conn.start(queue: queue)
        _ = packet.withUnsafeBytes { buf in
            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return Int32(-1) }
            return dsvpn_l4_ingest_packet(stack, base, buf.count)
        }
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
            if pendingProxyDNATv6.count >= 64 { pendingProxyDNATv6.removeAll(keepingCapacity: true) }
            pendingProxyDNATv6[qname] = list
        }

        if privacyMode != .off, let dohURL = proxyDoHURL, now >= proxyDoHCooldownUntil {
            if !inFlightProxyDoHv6.contains(qname), let queryPayload = buildDNSQueryPayload(qname: qname, qtype: 28, txID: 0) {
                inFlightProxyDoHv6.insert(qname)
                var req = URLRequest(url: dohURL)
                req.httpMethod = "POST"
                req.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
                req.setValue("application/dns-message", forHTTPHeaderField: "Accept")
                req.httpBody = queryPayload
                let session = ensureDoHSessionLocked()
                session.dataTask(with: req) { [weak self] data, response, error in
                    guard let self else { return }
                    let ok = error == nil && (response as? HTTPURLResponse)?.statusCode == 200
                    let resolved = (ok ? data.flatMap { Self.firstAAAARecordIPv6(from: $0) } : nil)
                    self.queue.async {
                        self.inFlightProxyDoHv6.remove(qname)
                        guard self.running, let handle = self.handle, let udp = self.udpSession else { return }
                        if let realV6 = resolved {
                            var toNet: [Data] = []
                            self.completeProxyDNSv6ResolutionLocked(qname: qname, realIPv6: realV6, handle: handle, toNetwork: &toNet)
                            if !toNet.isEmpty { self.sendNetworkDatagrams(toNet, via: udp) }
                        } else if !ok {
                            self.proxyDoHCooldownUntil = ProcessInfo.processInfo.systemUptime + 60
                            var toNet: [Data] = []
                            _ = self.startInTunnelDoTQueryLocked(qname: qname, qtype: 28, handle: handle, outgoing: &toNet)
                            if !toNet.isEmpty { self.sendNetworkDatagrams(toNet, via: udp) }
                        } else {
                            self.pendingProxyDNATv6.removeValue(forKey: qname)
                        }
                    }
                }.resume()
            }
            return nil
        }

        _ = startInTunnelDoTQueryLocked(qname: qname, qtype: 28, handle: handle, outgoing: &outgoing)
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
        if proxyRevDNATv6.count >= 2048 { proxyRevDNATv6.removeAll(keepingCapacity: true) }
        proxyRevDNATv6[ReverseDNATv6Key(proto: proto, clientPort: srcPort, remoteIPv6: realIPv6, remotePort: dstPort)] = fakeIPv6
        return copy
    }

    func applyReverseProxyDNATv6Locked(_ packet: inout Data) {
        guard !proxyRevDNATv6.isEmpty, packet.count >= 44, (packet[0] >> 4) == 6 else { return }
        let proto = packet[6]
        guard proto == 6 || proto == 17 else { return }
        let srcV6 = Data(packet[8..<24])
        let srcPort = (UInt16(packet[40]) << 8) | UInt16(packet[41])
        let dstPort = (UInt16(packet[42]) << 8) | UInt16(packet[43])
        guard let fakeV6 = proxyRevDNATv6[ReverseDNATv6Key(proto: proto, clientPort: dstPort, remoteIPv6: srcV6, remotePort: srcPort)] else { return }
        _ = packet.withUnsafeMutableBytes { buf in
            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return Int32(-1) }
            return fakeV6.withUnsafeBytes { srcBuf in
                guard let srcBase = srcBuf.bindMemory(to: UInt8.self).baseAddress else { return Int32(-1) }
                return dsvpn_l4_rewrite_ipv6(base, buf.count, srcBase, nil)
            }
        }
    }

    func completeProxyDNSv6ResolutionLocked(qname: String, realIPv6: Data, handle: OpaquePointer, toNetwork: inout [Data]) {
        let now = ProcessInfo.processInfo.systemUptime
        if proxyDNSv6Cache.count >= 512 { proxyDNSv6Cache.removeAll(keepingCapacity: true) }
        proxyDNSv6Cache[qname] = (realIPv6, now + 120)
        if let queued = pendingProxyDNATv6.removeValue(forKey: qname) {
            let cap = scratchOut.count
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

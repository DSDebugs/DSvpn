import Darwin
import DSVPNL3
import Foundation
import NetworkExtension
import os

// MARK: - Direct DNS/UDP/TCP L4 Forwarding & Proxy FakeIP DNAT

extension NativeL3Tunnel {
    func resetDirectDNSSessionLocked() {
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
                    let now = ProcessInfo.processInfo.systemUptime
                    for dgram in datagrams {
                        guard dgram.count >= 12 else { continue }
                        let txID = (UInt16(dgram[0]) << 8) | UInt16(dgram[1])
                        guard let matchedKey = self.pendingDirectDNS.keys.first(where: { $0.txID == txID }),
                              let pending = self.pendingDirectDNS.removeValue(forKey: matchedKey) else { continue }
                        if let ipStr = Self.firstARecordIPString(from: dgram) {
                            if self.directDNSCache.count >= 512 { self.directDNSCache.removeAll(keepingCapacity: true) }
                            self.directDNSCache[pending.qname] = (ipStr, now + 60)
                        }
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

    func ensureDoHSessionLocked() -> URLSession {
        if let existing = dohSession { return existing }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 1.5
        config.timeoutIntervalForResource = 2.0
        config.httpMaximumConnectionsPerHost = 2
        config.waitsForConnectivity = false
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.urlCache = nil
        let session = URLSession(configuration: config)
        dohSession = session
        return session
    }

    func forwardDirectDNSLocked(qname: String, packet: Data, ihl: Int) {
        let dnsOffset = ihl + 8
        guard packet.count >= dnsOffset + 12 else { return }
        let now = ProcessInfo.processInfo.systemUptime
        if privacyMode != .off, let url = directDoHURL, now >= directDoHCooldownUntil {
            let dnsPayload = Data(packet[dnsOffset...])
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
            req.setValue("application/dns-message", forHTTPHeaderField: "Accept")
            req.httpBody = dnsPayload
            let session = ensureDoHSessionLocked()
            session.dataTask(with: req) { [weak self] data, response, error in
                guard let self else { return }
                let ok = error == nil && (response as? HTTPURLResponse)?.statusCode == 200 && (data?.count ?? 0) >= 12
                self.queue.async {
                    autoreleasepool {
                        guard self.running else { return }
                        if ok, let dgram = data, let provider = self.provider {
                            let nowReply = ProcessInfo.processInfo.systemUptime
                            if let ipStr = Self.firstARecordIPString(from: dgram) {
                                if self.directDNSCache.count >= 512 { self.directDNSCache.removeAll(keepingCapacity: true) }
                                self.directDNSCache[qname] = (ipStr, nowReply + 60)
                            }
                            if let reply = L3PacketFilterRuntime.wrapIPv4DNSResponse(request: packet, ihl: ihl, dnsPayload: dgram) {
                                self.filterLock.withLock { $0 }?.recordDirectDNSAnswer(qname: qname, dnsPayload: dgram)
                                provider.packetFlow.writePackets([reply], withProtocols: [Self.protoV4])
                            }
                        } else {
                            self.directDoHCooldownUntil = ProcessInfo.processInfo.systemUptime + 30
                            self.forwardDirectDNSUDPLocked(qname: qname, packet: packet, ihl: ihl)
                        }
                    }
                }
            }.resume()
            return
        }
        forwardDirectDNSUDPLocked(qname: qname, packet: packet, ihl: ihl)
    }

    private func forwardDirectDNSUDPLocked(qname: String, packet: Data, ihl: Int) {
        let dnsOffset = ihl + 8
        guard packet.count >= dnsOffset + 12, let dns = ensureDirectDNSSessionLocked() else { return }
        let srcIP = (UInt32(packet[12]) << 24) | (UInt32(packet[13]) << 16) | (UInt32(packet[14]) << 8) | UInt32(packet[15])
        let srcPort = (UInt16(packet[ihl]) << 8) | UInt16(packet[ihl + 1])
        let dnsPayload = Data(packet[dnsOffset...])
        let txID = (UInt16(dnsPayload[0]) << 8) | UInt16(dnsPayload[1])
        let key = DirectDNSKey(srcIP: srcIP, srcPort: srcPort, txID: txID)
        if pendingDirectDNS.count >= 256, let oldest = pendingDirectDNS.min(by: { $0.value.sentAt < $1.value.sentAt })?.key {
            pendingDirectDNS.removeValue(forKey: oldest)
        }
        pendingDirectDNS[key] = (packet, ihl, qname, ProcessInfo.processInfo.systemUptime)
        dns.writeDatagram(dnsPayload) { _ in }
    }

    func flushExpiredDirectDNSLocked(handle: OpaquePointer, session: NWUDPSession) {
        let now = ProcessInfo.processInfo.systemUptime
        let expiredKeys = pendingDirectDNS.compactMap { (k, v) in (now - v.sentAt >= 0.8) ? k : nil }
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

    func forwardDirectUDPLocked(host: String?, targetIP: UInt32, targetPort: UInt16, packet: Data, ihl: Int) {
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
            let targetHost: String
            if let host {
                if let cached = directDNSCache[host], cached.expiresAt > now {
                    targetHost = cached.ip
                } else {
                    targetHost = host
                }
            } else {
                targetHost = Self.ipString(targetIP)
            }
            let remote = NWHostEndpoint(hostname: targetHost, port: "\(targetPort)")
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

    func flushExpiredDirectUDPFlowsLocked() {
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

    func resetDirectUDPFlowsLocked() {
        for (_, s) in directUDPSessions {
            s.setReadHandler({ _, _ in }, maxDatagrams: 0)
            s.cancel()
        }
        directUDPSessions.removeAll(keepingCapacity: true)
        directUDPMeta.removeAll(keepingCapacity: true)
    }



    // MARK: - Rust L4 Userspace TCP (smoltcp + NWTCPConnection)

    func handleDirectTCPLocked(
        host: String?,
        targetIP: UInt32,
        targetPort: UInt16,
        packet: Data,
        ihl: Int,
        localReplies: inout [Data],
        localProtocols: inout [NSNumber]
    ) {
        guard running, let provider, let l4Stack, packet.count >= ihl + 20 else { return }
        let srcIP = (UInt32(packet[12]) << 24) | (UInt32(packet[13]) << 16) | (UInt32(packet[14]) << 8) | UInt32(packet[15])
        let srcPort = (UInt16(packet[ihl]) << 8) | UInt16(packet[ihl + 1])
        let tupleKey = "\(srcIP):\(srcPort):\(targetIP):\(targetPort)"
        let now = ProcessInfo.processInfo.systemUptime

        if let existingID = directTCPTuples[tupleKey], let flow = directTCPFlows[existingID] {
            flow.lastActive = now
            let rc = packet.withUnsafeBytes { buf -> Int32 in
                guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                return dsvpn_l4_ingest_packet(l4Stack, base, packet.count)
            }
            if rc != 0 {
                closeDirectTCPFlowLocked(flowID: existingID, abort: true)
            }
            return
        }

        let flags = packet[ihl + 13]
        let isSyn = (flags & 0x02) != 0 && (flags & 0x10) == 0
        guard isSyn else {
            if let rst = L3PacketFilterRuntime.buildTCPRstResponse(request: packet) {
                localReplies.append(rst)
                localProtocols.append(Self.protoV4)
            }
            return
        }

        if directTCPFlows.count >= 256, let oldest = directTCPFlows.min(by: { $0.value.lastActive < $1.value.lastActive })?.key {
            closeDirectTCPFlowLocked(flowID: oldest, abort: true)
        }

        let flowID = dsvpn_l4_open_tcp(l4Stack, targetIP, targetPort)
        guard flowID != 0 else {
            if let rst = L3PacketFilterRuntime.buildTCPRstResponse(request: packet) {
                localReplies.append(rst)
                localProtocols.append(Self.protoV4)
            }
            return
        }

        let targetHost: String
        if let host {
            if let cached = directDNSCache[host], cached.expiresAt > now {
                targetHost = cached.ip
            } else {
                targetHost = host
            }
        } else {
            targetHost = Self.ipString(targetIP)
        }

        let conn = provider.createTCPConnection(to: NWHostEndpoint(hostname: targetHost, port: "\(targetPort)"), enableTLS: false, tlsParameters: nil, delegate: nil)
        let flow = DirectTCPFlow(flowID: flowID, tupleKey: tupleKey, connection: conn, now: now)
        directTCPFlows[flowID] = flow
        directTCPTuples[tupleKey] = flowID

        let rc = packet.withUnsafeBytes { buf -> Int32 in
            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
            return dsvpn_l4_ingest_packet(l4Stack, base, packet.count)
        }
        if rc != 0 {
            closeDirectTCPFlowLocked(flowID: flowID, abort: true)
            return
        }
        startDirectTCPReadLocked(flow: flow)
    }

    func startDirectTCPReadLocked(flow: DirectTCPFlow) {
        guard running, !flow.reading, !flow.eofFromServer else { return }
        flow.reading = true
        let flowID = flow.flowID
        flow.connection.readMinimumLength(1, maximumLength: 16_384) { [weak self] data, error in
            guard let self else { return }
            self.queue.async {
                autoreleasepool {
                    guard self.running, let cur = self.directTCPFlows[flowID], let l4Stack = self.l4Stack else { return }
                    cur.reading = false
                    cur.lastActive = ProcessInfo.processInfo.systemUptime
                    if let data, !data.isEmpty {
                        self.statsLock.withLock {
                            $0.rx &+= UInt64(data.count)
                            $0.pOut &+= 1
                        }
                        var offset = 0
                        while offset < data.count {
                            let chunkCount = data.count - offset
                            let written = data.withUnsafeBytes { buf -> Int in
                                guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                                return Int(dsvpn_l4_tcp_send(l4Stack, flowID, base.advanced(by: offset), chunkCount))
                            }
                            if written <= 0 { break }
                            offset += written
                        }
                        self.pollL4AndPumpLocked()
                    }
                    if error != nil || data == nil || data?.isEmpty == true {
                        cur.eofFromServer = true
                        dsvpn_l4_tcp_close(l4Stack, flowID)
                        self.pollL4AndPumpLocked()
                    } else {
                        self.startDirectTCPReadLocked(flow: cur)
                    }
                }
            }
        }
    }

    func pollL4AndPumpLocked() {
        guard running, let l4Stack, let provider else { return }
        let nowMs = Int64(ProcessInfo.processInfo.systemUptime * 1000)
        _ = dsvpn_l4_poll(l4Stack, nowMs)

        // 1. Drain smoltcp TX packets back to packetFlow
        var replies: [Data] = []
        var protos: [NSNumber] = []
        let cap = scratchOut.count
        while true {
            let n = scratchOut.withUnsafeMutableBufferPointer { buf in
                dsvpn_l4_pop_packet(l4Stack, buf.baseAddress, cap)
            }
            if n <= 0 { break }
            let popped = Data(scratchOut.prefix(n))
            replies.append(popped)
            protos.append((!popped.isEmpty && (popped[0] >> 4) == 6) ? Self.protoV6 : Self.protoV4)
        }
        if !replies.isEmpty {
            provider.packetFlow.writePackets(replies, withProtocols: protos)
        }

        // 2. Pump App -> Server bytes from smoltcp into NWTCPConnection
        let activeIDs = Array(directTCPFlows.keys)
        var needSecondPoll = false
        for flowID in activeIDs {
            guard let flow = directTCPFlows[flowID] else { continue }
            let bufCap = l4Scratch.count
            let n = l4Scratch.withUnsafeMutableBufferPointer { buf in
                dsvpn_l4_tcp_recv(l4Stack, flowID, buf.baseAddress, bufCap)
            }
            if n > 0 {
                let chunk = Data(l4Scratch.prefix(n))
                flow.pendingWrite.append(chunk)
                flow.lastActive = ProcessInfo.processInfo.systemUptime
                statsLock.withLock {
                    $0.tx &+= UInt64(n)
                    $0.pIn &+= 1
                }
                flushDirectTCPWriteLocked(flow: flow)
                needSecondPoll = true
            } else if n == -2 && !flow.eofFromApp {
                flow.eofFromApp = true
                if flow.pendingWrite.isEmpty && !flow.writing {
                    flow.connection.writeClose()
                }
            }

            let st = dsvpn_l4_tcp_state(l4Stack, flowID)
            if st == 0 || (st == 3 && flow.eofFromApp && flow.eofFromServer) {
                closeDirectTCPFlowLocked(flowID: flowID, abort: false)
            }
        }
        if needSecondPoll {
            _ = dsvpn_l4_poll(l4Stack, nowMs)
            var extraReplies: [Data] = []
            var extraProtos: [NSNumber] = []
            while true {
                let n = scratchOut.withUnsafeMutableBufferPointer { buf in
                    dsvpn_l4_pop_packet(l4Stack, buf.baseAddress, cap)
                }
                if n <= 0 { break }
                extraReplies.append(Data(scratchOut.prefix(n)))
                extraProtos.append(Self.protoV4)
            }
            if !extraReplies.isEmpty {
                provider.packetFlow.writePackets(extraReplies, withProtocols: extraProtos)
            }
        }
    }

    private func flushDirectTCPWriteLocked(flow: DirectTCPFlow) {
        guard running, !flow.writing, !flow.pendingWrite.isEmpty else { return }
        let chunk = flow.pendingWrite
        flow.pendingWrite.removeAll(keepingCapacity: true)
        flow.writing = true
        let flowID = flow.flowID
        flow.connection.write(chunk) { [weak self] error in
            guard let self else { return }
            self.queue.async {
                guard let cur = self.directTCPFlows[flowID] else { return }
                cur.writing = false
                if error != nil {
                    self.closeDirectTCPFlowLocked(flowID: flowID, abort: true)
                    return
                }
                if !cur.pendingWrite.isEmpty {
                    self.flushDirectTCPWriteLocked(flow: cur)
                } else if cur.eofFromApp {
                    cur.connection.writeClose()
                }
            }
        }
    }

    func flushExpiredDirectTCPFlowsLocked() {
        guard !directTCPFlows.isEmpty else { return }
        let now = ProcessInfo.processInfo.systemUptime
        let expired = directTCPFlows.compactMap { (id, flow) in (now - flow.lastActive >= 60) ? id : nil }
        for id in expired {
            closeDirectTCPFlowLocked(flowID: id, abort: true)
        }
    }

    func closeDirectTCPFlowLocked(flowID: UInt64, abort: Bool) {
        guard let flow = directTCPFlows.removeValue(forKey: flowID) else { return }
        directTCPTuples.removeValue(forKey: flow.tupleKey)
        flow.connection.cancel()
        if let l4Stack {
            if abort {
                dsvpn_l4_tcp_abort(l4Stack, flowID)
            } else {
                dsvpn_l4_tcp_remove(l4Stack, flowID)
            }
        }
    }

    func resetDirectTCPFlowsLocked() {
        for (id, flow) in directTCPFlows {
            flow.connection.cancel()
            if let l4Stack {
                dsvpn_l4_tcp_abort(l4Stack, id)
            }
        }
        directTCPFlows.removeAll(keepingCapacity: true)
        directTCPTuples.removeAll(keepingCapacity: true)
    }

    // MARK: - Proxy FakeIP DNAT & In-Tunnel 1.1.1.1:53 Resolver

    func resolveOrQueueProxyFakeIPLocked(
        qname: String,
        fakeIP: UInt32,
        proto: UInt8,
        srcPort: UInt16,
        dstPort: UInt16,
        packet: Data,
        handle: OpaquePointer,
        outgoing: inout [Data]
    ) -> Data? {
        let now = ProcessInfo.processInfo.systemUptime
        if let cached = proxyDNSCache[qname], cached.expiresAt > now {
            return rewriteAndTrackProxyDNATLocked(packet: packet, proto: proto, srcPort: srcPort, dstPort: dstPort, fakeIP: fakeIP, realIP: cached.ip)
        }

        var list = pendingProxyDNAT[qname] ?? []
        if list.count < 16 {
            list.append(PendingDNATPacket(packet: packet, proto: proto, srcPort: srcPort, dstPort: dstPort, fakeIP: fakeIP, queuedAt: now))
            if pendingProxyDNAT.count >= 64 { pendingProxyDNAT.removeAll(keepingCapacity: true) }
            pendingProxyDNAT[qname] = list
        }

        if privacyMode != .off, let dohURL = proxyDoHURL, now >= proxyDoHCooldownUntil {
            if !inFlightProxyDoH.contains(qname), let queryPayload = buildDNSAQueryPayload(qname: qname, txID: 0) {
                inFlightProxyDoH.insert(qname)
                var req = URLRequest(url: dohURL)
                req.httpMethod = "POST"
                req.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
                req.setValue("application/dns-message", forHTTPHeaderField: "Accept")
                req.httpBody = queryPayload
                let session = ensureDoHSessionLocked()
                session.dataTask(with: req) { [weak self] data, response, error in
                    guard let self else { return }
                    let ok = error == nil && (response as? HTTPURLResponse)?.statusCode == 200
                    let resolvedIP = (ok ? data.flatMap { Self.firstARecordIPv4(from: $0) } : nil)
                    self.queue.async {
                        autoreleasepool {
                            self.inFlightProxyDoH.remove(qname)
                            guard self.running, let handle = self.handle, let udp = self.udpSession else { return }
                            if let realIP = resolvedIP {
                                var toNetwork: [Data] = []
                                self.completeProxyDNSResolutionLocked(qname: qname, realIP: realIP, handle: handle, toNetwork: &toNetwork)
                                if !toNetwork.isEmpty {
                                    self.sendNetworkDatagrams(toNetwork, via: udp)
                                }
                            } else if !ok {
                                // Direct DoH unreachable on this physical network (e.g. GFW); cool down and use in-tunnel encrypted DoT (853).
                                self.proxyDoHCooldownUntil = ProcessInfo.processInfo.systemUptime + 60
                                if self.pendingProxyDNAT[qname] != nil {
                                    var toNetwork: [Data] = []
                                    if !self.startInTunnelDoTQueryLocked(qname: qname, qtype: 1, handle: handle, outgoing: &toNetwork),
                                       self.privacyMode != .strict {
                                        self.enqueueInTunnelProxyDNSLocked(qname: qname, handle: handle, outgoing: &toNetwork)
                                    }
                                    if !toNetwork.isEmpty {
                                        self.sendNetworkDatagrams(toNetwork, via: udp)
                                    }
                                }
                            } else {
                                self.pendingProxyDNAT.removeValue(forKey: qname)
                            }
                        }
                    }
                }.resume()
            }
            return nil
        }

        if privacyMode != .off {
            if startInTunnelDoTQueryLocked(qname: qname, qtype: 1, handle: handle, outgoing: &outgoing) {
                return nil
            }
            if privacyMode == .strict { return nil }
        }
        enqueueInTunnelProxyDNSLocked(qname: qname, handle: handle, outgoing: &outgoing)
        return nil
    }

    private func rewriteAndTrackProxyDNATLocked(
        packet: Data,
        proto: UInt8,
        srcPort: UInt16,
        dstPort: UInt16,
        fakeIP: UInt32,
        realIP: UInt32
    ) -> Data? {
        var copy = packet
        let rc = copy.withUnsafeMutableBytes { buf -> Int32 in
            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
            return dsvpn_l4_rewrite_ipv4(base, buf.count, 0, realIP)
        }
        guard rc == 0 else { return nil }
        if proxyRevDNAT.count >= 2048 { proxyRevDNAT.removeAll(keepingCapacity: true) }
        proxyRevDNAT[ReverseDNATKey(proto: proto, clientPort: srcPort, remoteIP: realIP, remotePort: dstPort)] = fakeIP
        return copy
    }

    func applyReverseProxyDNATLocked(_ packet: inout Data) {
        guard packet.count >= 24, (packet[0] >> 4) == 4 else { return }
        let ihl = Int(packet[0] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 4 else { return }
        let proto = packet[9]
        guard proto == 6 || proto == 17 else { return }
        let srcIP = (UInt32(packet[12]) << 24) | (UInt32(packet[13]) << 16) | (UInt32(packet[14]) << 8) | UInt32(packet[15])
        let srcPort = (UInt16(packet[ihl]) << 8) | UInt16(packet[ihl + 1])
        let dstPort = (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])
        guard let fakeIP = proxyRevDNAT[ReverseDNATKey(proto: proto, clientPort: dstPort, remoteIP: srcIP, remotePort: srcPort)] else { return }
        _ = packet.withUnsafeMutableBytes { buf in
            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return Int32(-1) }
            return dsvpn_l4_rewrite_ipv4(base, buf.count, fakeIP, 0)
        }
    }

    func handleInternalProxyDNSResponseLocked(_ packet: Data, handle: OpaquePointer, toNetwork: inout [Data]) -> Bool {
        guard !inFlightProxyDNS.isEmpty, packet.count >= 40, (packet[0] >> 4) == 4, packet[9] == 17 else { return false }
        let ihl = Int(packet[0] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 8 + 12 else { return false }
        let srcIP = (UInt32(packet[12]) << 24) | (UInt32(packet[13]) << 16) | (UInt32(packet[14]) << 8) | UInt32(packet[15])
        let srcPort = (UInt16(packet[ihl]) << 8) | UInt16(packet[ihl + 1])
        let dstPort = (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])
        guard srcIP == proxyFallbackDNSIPv4, srcPort == 53 else { return false }
        let dnsOffset = ihl + 8
        let txID = (UInt16(packet[dnsOffset]) << 8) | UInt16(packet[dnsOffset + 1])
        guard let req = inFlightProxyDNS[txID], req.srcPort == dstPort else { return false }
        inFlightProxyDNS.removeValue(forKey: txID)

        let dnsPayload = Data(packet[dnsOffset...])
        if let realIP = Self.firstARecordIPv4(from: dnsPayload) {
            completeProxyDNSResolutionLocked(qname: req.qname, realIP: realIP, handle: handle, toNetwork: &toNetwork)
        } else {
            pendingProxyDNAT.removeValue(forKey: req.qname)
        }
        return true
    }

    func flushExpiredProxyDNATLocked() {
        let now = ProcessInfo.processInfo.systemUptime
        inFlightProxyDNS = inFlightProxyDNS.filter { now - $0.value.sentAt < 4.0 }
        let expiredHosts = pendingProxyDNAT.compactMap { (k, v) in (v.first.map { now - $0.queuedAt >= 4.0 } ?? true) ? k : nil }
        for h in expiredHosts { pendingProxyDNAT.removeValue(forKey: h) }
    }

    func enqueueInTunnelProxyDNSLocked(qname: String, handle: OpaquePointer, outgoing: inout [Data]) {
        let now = ProcessInfo.processInfo.systemUptime
        let alreadyQuerying = inFlightProxyDNS.values.contains { $0.qname == qname && now - $0.sentAt < 1.0 }
        guard !alreadyQuerying, let account = currentAccount,
              let queryPkt = buildProxyDNSQueryPacket(qname: qname, srcIPString: account.ipv4) else { return }
        let cap = scratchOut.count
        let res = queryPkt.pkt.withUnsafeBytes { srcBuf -> DSVPNL3Result in
            guard let base = srcBuf.bindMemory(to: UInt8.self).baseAddress else { return DSVPNL3Result(action: DSVPN_L3_ERR, len: 0) }
            return scratchOut.withUnsafeMutableBufferPointer { dstBuf in
                dsvpn_l3_encapsulate(handle, base, queryPkt.pkt.count, dstBuf.baseAddress, cap)
            }
        }
        if res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 {
            outgoing.append(Data(scratchOut.prefix(res.len)))
            inFlightProxyDNS[queryPkt.txID] = (qname: qname, srcPort: queryPkt.srcPort, sentAt: now)
        }
    }

    func completeProxyDNSResolutionLocked(qname: String, realIP: UInt32, handle: OpaquePointer, toNetwork: inout [Data]) {
        let now = ProcessInfo.processInfo.systemUptime
        if proxyDNSCache.count >= 512 { proxyDNSCache.removeAll(keepingCapacity: true) }
        proxyDNSCache[qname] = (realIP, now + 120)
        if let queued = pendingProxyDNAT.removeValue(forKey: qname) {
            let cap = scratchOut.count
            for item in queued {
                guard let rewritten = rewriteAndTrackProxyDNATLocked(
                    packet: item.packet, proto: item.proto,
                    srcPort: item.srcPort, dstPort: item.dstPort,
                    fakeIP: item.fakeIP, realIP: realIP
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

    func resetProxyDNATLocked() {
        proxyDNSCache.removeAll(keepingCapacity: true)
        inFlightProxyDNS.removeAll(keepingCapacity: true)
        inFlightProxyDoH.removeAll(keepingCapacity: true)
        pendingProxyDNAT.removeAll(keepingCapacity: true)
        proxyRevDNAT.removeAll(keepingCapacity: true)
        directDNSCache.removeAll(keepingCapacity: true)
        sniCheckedFlows.removeAll(keepingCapacity: true)
        resetPhase2StateLocked()
    }

    func shouldBlockBySNISniffLocked(packet: Data, filter: L3PacketFilterRuntime) -> Bool {
        guard packet.count >= 44, (packet[0] >> 4) == 4, packet[9] == 6 else { return false }
        let ihl = Int(packet[0] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 20 else { return false }
        let tcpHdrLen = Int(packet[ihl + 12] >> 4) * 4
        let payloadOffset = ihl + tcpHdrLen
        guard tcpHdrLen >= 20, payloadOffset < packet.count else { return false }
        let srcIP = (UInt32(packet[12]) << 24) | (UInt32(packet[13]) << 16) | (UInt32(packet[14]) << 8) | UInt32(packet[15])
        let dstIP = (UInt32(packet[16]) << 24) | (UInt32(packet[17]) << 16) | (UInt32(packet[18]) << 8) | UInt32(packet[19])
        let srcPort = (UInt16(packet[ihl]) << 8) | UInt16(packet[ihl + 1])
        let dstPort = (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])
        let key = "\(srcIP):\(srcPort):\(dstIP):\(dstPort)"
        if sniCheckedFlows.contains(key) { return false }
        if sniCheckedFlows.count >= 512 { sniCheckedFlows.removeAll(keepingCapacity: true) }
        sniCheckedFlows.insert(key)

        var hostBuf = [UInt8](repeating: 0, count: 256)
        let hostLen = packet.withUnsafeBytes { buf -> Int in
            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return 0 }
            return dsvpn_l4_sniff_host(base.advanced(by: payloadOffset), packet.count - payloadOffset, &hostBuf, hostBuf.count)
        }
        guard hostLen > 0, let sniffedHost = String(bytes: hostBuf.prefix(hostLen), encoding: .utf8) else { return false }
        if let match = filter.matchDomainForSNI(sniffedHost), match.action == .reject {
            filter.recordExternalEvent(
                proto: "TCP", host: sniffedHost, port: dstPort, ip: Self.ipString(dstIP),
                action: .reject, detail: "SNI-\(match.kind)", bytes: UInt64(packet.count), note: "SNI 嗅探已拦截"
            )
            return true
        }
        return false
    }

    private func buildDNSAQueryPayload(qname: String, txID: UInt16) -> Data? {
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
        dns.append(contentsOf: [0x00, 0x00, 0x01, 0x00, 0x01]) // QTYPE=A, QCLASS=IN
        return dns
    }

    private func buildProxyDNSQueryPacket(qname: String, srcIPString: String) -> (pkt: Data, txID: UInt16, srcPort: UInt16)? {
        let octets = srcIPString.split(separator: ".").compactMap { UInt8($0) }
        guard octets.count == 4 else { return nil }
        nextProxyDNSTxID = nextProxyDNSTxID &+ 1; if nextProxyDNSTxID == 0 { nextProxyDNSTxID = 1 }
        nextProxyDNSPort = nextProxyDNSPort >= 60000 ? 45000 : (nextProxyDNSPort &+ 1)
        let txID = nextProxyDNSTxID
        let srcPort = nextProxyDNSPort

        guard let dns = buildDNSAQueryPayload(qname: qname, txID: txID) else { return nil }

        let totalLen = 20 + 8 + dns.count
        var pkt = Data(repeating: 0, count: 28)
        pkt[0] = 0x45
        pkt[2] = UInt8(totalLen >> 8); pkt[3] = UInt8(totalLen & 0xFF)
        pkt[8] = 64; pkt[9] = 17
        pkt[12] = octets[0]; pkt[13] = octets[1]; pkt[14] = octets[2]; pkt[15] = octets[3]
        pkt[16] = UInt8((proxyFallbackDNSIPv4 >> 24) & 0xFF)
        pkt[17] = UInt8((proxyFallbackDNSIPv4 >> 16) & 0xFF)
        pkt[18] = UInt8((proxyFallbackDNSIPv4 >> 8) & 0xFF)
        pkt[19] = UInt8(proxyFallbackDNSIPv4 & 0xFF)
        var ipSum: UInt32 = 0
        for i in stride(from: 0, to: 20, by: 2) { ipSum += (UInt32(pkt[i]) << 8) | UInt32(pkt[i + 1]) }
        while (ipSum >> 16) != 0 { ipSum = (ipSum & 0xFFFF) + (ipSum >> 16) }
        let ipCsum = ~UInt16(ipSum & 0xFFFF)
        pkt[10] = UInt8(ipCsum >> 8); pkt[11] = UInt8(ipCsum & 0xFF)

        pkt[20] = UInt8(srcPort >> 8); pkt[21] = UInt8(srcPort & 0xFF)
        pkt[22] = 0; pkt[23] = 53
        let udpLen = UInt16(8 + dns.count)
        pkt[24] = UInt8(udpLen >> 8); pkt[25] = UInt8(udpLen & 0xFF)
        pkt.append(dns)
        return (pkt, txID, srcPort)
    }

    static func firstARecordIPv4(from dnsPayload: Data) -> UInt32? {
        guard dnsPayload.count >= 12 else { return nil }
        let qd = Int((UInt16(dnsPayload[4]) << 8) | UInt16(dnsPayload[5]))
        let an = Int((UInt16(dnsPayload[6]) << 8) | UInt16(dnsPayload[7]))
        guard qd >= 1, an >= 1 else { return nil }
        var pos = 12
        for _ in 0..<qd {
            while pos < dnsPayload.count {
                let l = Int(dnsPayload[pos]); pos += 1
                if l == 0 { break }
                if (l & 0xC0) == 0xC0 { pos += 1; break }
                pos += l
            }
            pos += 4
        }
        for _ in 0..<an {
            while pos < dnsPayload.count {
                let l = Int(dnsPayload[pos]); pos += 1
                if l == 0 { break }
                if (l & 0xC0) == 0xC0 { pos += 1; break }
                pos += l
            }
            guard pos + 10 <= dnsPayload.count else { return nil }
            let rrType = (UInt16(dnsPayload[pos]) << 8) | UInt16(dnsPayload[pos + 1])
            let rrClass = (UInt16(dnsPayload[pos + 2]) << 8) | UInt16(dnsPayload[pos + 3])
            let rdLen = Int((UInt16(dnsPayload[pos + 8]) << 8) | UInt16(dnsPayload[pos + 9]))
            pos += 10
            guard pos + rdLen <= dnsPayload.count else { return nil }
            if rrType == 1 && rrClass == 1 && rdLen == 4 {
                return (UInt32(dnsPayload[pos]) << 24) | (UInt32(dnsPayload[pos + 1]) << 16) | (UInt32(dnsPayload[pos + 2]) << 8) | UInt32(dnsPayload[pos + 3])
            }
            pos += rdLen
        }
        return nil
    }

    private static func firstARecordIPString(from dnsPayload: Data) -> String? {
        firstARecordIPv4(from: dnsPayload).map { ipString($0) }
    }

    static func ipString(_ ip: UInt32) -> String {
        "\(ip >> 24).\((ip >> 16) & 0xFF).\((ip >> 8) & 0xFF).\(ip & 0xFF)"
    }

    static func parseIPv4(_ text: String?) -> UInt32? {
        guard let text else { return nil }
        let parts = text.split(separator: ".").compactMap { UInt8($0) }
        guard parts.count == 4 else { return nil }
        return (UInt32(parts[0]) << 24) | (UInt32(parts[1]) << 16) | (UInt32(parts[2]) << 8) | UInt32(parts[3])
    }
}

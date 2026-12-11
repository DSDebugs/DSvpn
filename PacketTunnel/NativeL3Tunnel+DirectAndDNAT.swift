import Darwin
import DSVPNL3
import Foundation
import Network
import NetworkExtension
import os

// MARK: - Direct DNS/UDP/TCP L4 Forwarding & Proxy FakeIP DNAT

extension NativeL3Tunnel {
    func resetDirectDNSSessionLocked(releaseCapacity: Bool = false) {
        if let dns = directDNSSession {
            dns.setReadHandler({ _, _ in }, maxDatagrams: 0)
            dns.cancel()
            directDNSSession = nil
        }
        pendingDirectDNS.removeAll(keepingCapacity: !releaseCapacity)
    }

    private func ensureDirectDNSSessionLocked() -> NWUDPSession? {
        if let existing = directDNSSession {
            if existing.state != .failed && existing.state != .cancelled {
                return existing
            }
            cancelUDPSession(existing)
            directDNSSession = nil
        }
        guard let provider else { return nil }
        let remote = NWHostEndpoint(hostname: directFallbackDNSIP, port: "53")
        let dns = provider.createUDPSession(to: remote, from: nil)
        dns.setReadHandler({ [weak self, weak dns] datagrams, error in
            guard let self, let dns, error == nil, let datagrams, !datagrams.isEmpty else { return }
            self.queue.async {
                autoreleasepool {
                    guard self.running, self.directDNSSession === dns, let provider = self.provider else { return }
                    var replies: [Data] = []
                    var protos: [NSNumber] = []
                    let filter = self.filterLock.withLock { $0 }
                    let now = ProcessInfo.processInfo.systemUptime
                    for dgram in datagrams {
                        guard dgram.count >= 12 else { continue }
                        let upstreamTxID = (UInt16(dgram[0]) << 8) | UInt16(dgram[1])
                        guard let pending = self.pendingDirectDNS.removeValue(forKey: upstreamTxID) else { continue }
                        var restored = dgram
                        restored[0] = UInt8((pending.clientTxID >> 8) & 0xFF)
                        restored[1] = UInt8(pending.clientTxID & 0xFF)
                        self.cacheDirectDNSAnswersLocked(qname: pending.qname, dnsPayload: restored, now: now)
                        let isIPv6Req = !pending.request.isEmpty && (pending.request[0] >> 4) == 6
                        let wrapped = isIPv6Req
                            ? L3PacketFilterRuntime.wrapIPv6DNSResponse(request: pending.request, l4Offset: pending.ihl, dnsPayload: restored)
                            : L3PacketFilterRuntime.wrapIPv4DNSResponse(request: pending.request, ihl: pending.ihl, dnsPayload: restored)
                        if let reply = wrapped {
                            filter?.recordDirectDNSAnswer(qname: pending.qname, dnsPayload: restored)
                            replies.append(reply)
                            protos.append(isIPv6Req ? Self.protoV6 : Self.protoV4)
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
        lastDoHActivityUptime = ProcessInfo.processInfo.systemUptime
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
        guard privacyMode != .strict else { return }
        let dnsOffset = ihl + 8
        guard packet.count >= dnsOffset + 12 else { return }
        let now = ProcessInfo.processInfo.systemUptime
        if privacyMode != .off, let url = directDoHURL, now >= directDoHCooldownUntil,
           inFlightDirectDoHCount < Self.maxInFlightDirectDoH {
            inFlightDirectDoHCount += 1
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
                        if self.inFlightDirectDoHCount > 0 {
                            self.inFlightDirectDoHCount -= 1
                        }
                        guard self.running else { return }
                        if ok, let dgram = data, let provider = self.provider {
                            let nowReply = ProcessInfo.processInfo.systemUptime
                            self.cacheDirectDNSAnswersLocked(qname: qname, dnsPayload: dgram, now: nowReply)
                            let isIPv6Req = !packet.isEmpty && (packet[0] >> 4) == 6
                            let wrapped = isIPv6Req
                                ? L3PacketFilterRuntime.wrapIPv6DNSResponse(request: packet, l4Offset: ihl, dnsPayload: dgram)
                                : L3PacketFilterRuntime.wrapIPv4DNSResponse(request: packet, ihl: ihl, dnsPayload: dgram)
                            if let reply = wrapped {
                                self.filterLock.withLock { $0 }?.recordDirectDNSAnswer(qname: qname, dnsPayload: dgram)
                                provider.packetFlow.writePackets([reply], withProtocols: [isIPv6Req ? Self.protoV6 : Self.protoV4])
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
        var dnsPayload = Data(packet[dnsOffset...])
        let clientTxID = (UInt16(dnsPayload[0]) << 8) | UInt16(dnsPayload[1])
        if pendingDirectDNS.count >= 256, let oldest = pendingDirectDNS.min(by: { $0.value.sentAt < $1.value.sentAt })?.key {
            pendingDirectDNS.removeValue(forKey: oldest)
        }
        nextDirectDNSTxID = nextDirectDNSTxID &+ 1
        if nextDirectDNSTxID == 0 { nextDirectDNSTxID = 1 }
        let upstreamTxID = nextDirectDNSTxID
        dnsPayload[0] = UInt8((upstreamTxID >> 8) & 0xFF)
        dnsPayload[1] = UInt8(upstreamTxID & 0xFF)
        pendingDirectDNS[upstreamTxID] = (clientTxID, packet, ihl, qname, ProcessInfo.processInfo.systemUptime)
        dns.writeDatagram(dnsPayload) { _ in }
    }

    private static func isPrivateOrLoopbackIPv4(_ ip: UInt32) -> Bool {
        let b0 = (ip >> 24) & 0xFF
        let b1 = (ip >> 16) & 0xFF
        return b0 == 10
            || b0 == 127
            || (b0 == 172 && (16...31).contains(b1))
            || (b0 == 192 && b1 == 168)
            || (b0 == 100 && (64...127).contains(b1))
            || (b0 == 169 && b1 == 254)
    }

    func flushExpiredDirectDNSLocked(handle: OpaquePointer, session: NWUDPSession) {
        let now = ProcessInfo.processInfo.systemUptime
        // Reclaim idle URLSession DoH stack after 60s to preserve PacketTunnel 50MB Jetsam headroom.
        if let activeDoH = dohSession, inFlightDirectDoHCount == 0, inFlightProxyDoH.isEmpty,
           lastDoHActivityUptime > 0, now - lastDoHActivityUptime >= 60 {
            activeDoH.finishTasksAndInvalidate()
            dohSession = nil
            lastDoHActivityUptime = 0
        }
        let expiredKeys = pendingDirectDNS.compactMap { (k, v) in (now - v.sentAt >= 0.8) ? k : nil }
        guard !expiredKeys.isEmpty else { return }
        var fallbackOut: [Data] = []
        let cap = scratchOut.count
        for k in expiredKeys {
            guard let item = pendingDirectDNS.removeValue(forKey: k) else { continue }
            var reqPacket = item.request
            if reqPacket.count >= 28, (reqPacket[0] >> 4) == 4 {
                let dstIP = (UInt32(reqPacket[16]) << 24) | (UInt32(reqPacket[17]) << 16) | (UInt32(reqPacket[18]) << 8) | UInt32(reqPacket[19])
                if Self.isPrivateOrLoopbackIPv4(dstIP) {
                    _ = reqPacket.withUnsafeMutableBytes { buf -> Int32 in
                        guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                        return dsvpn_l4_rewrite_ipv4(base, buf.count, 0, 0x0101_0101)
                    }
                }
            }
            let res = reqPacket.withUnsafeBytes { srcBuf -> DSVPNL3Result in
                guard let srcBase = srcBuf.bindMemory(to: UInt8.self).baseAddress else {
                    return DSVPNL3Result(action: DSVPN_L3_ERR, len: 0)
                }
                return scratchOut.withUnsafeMutableBufferPointer { dstBuf in
                    dsvpn_l3_encapsulate(handle, srcBase, reqPacket.count, dstBuf.baseAddress, cap)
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
        if let existing = directUDPSessions[flowKey], existing.state != .failed && existing.state != .cancelled {
            session = existing
        } else {
            if let dead = directUDPSessions.removeValue(forKey: flowKey) {
                cancelUDPSession(dead)
            }
            if directUDPSessions.count >= Self.maxDirectUDPFlows {
                evictOldestDirectUDPFlowLocked()
            }
            let targetHost: String
            if let host {
                guard let resolved = resolveDirectTargetHostLocked(host: host, preferIPv6: false, now: now) else { return }
                targetHost = resolved
            } else {
                targetHost = Self.ipString(targetIP)
            }
            let remote = NWHostEndpoint(hostname: targetHost, port: "\(targetPort)")
            let s = provider.createUDPSession(to: remote, from: nil)
            s.setReadHandler({ [weak self, weak s] datagrams, error in
                guard let self, let s else { return }
                if error != nil {
                    self.queue.async {
                        guard self.directUDPSessions[flowKey] === s else { return }
                        self.directUDPSessions.removeValue(forKey: flowKey)
                        self.directUDPMeta.removeValue(forKey: flowKey)
                        self.cancelUDPSession(s)
                    }
                    return
                }
                guard let datagrams, !datagrams.isEmpty else { return }
                self.queue.async {
                    autoreleasepool {
                        guard self.directUDPSessions[flowKey] === s else { return }
                        self.handleDirectUDPReplyLocked(flowKey: flowKey, datagrams: datagrams)
                    }
                }
            }, maxDatagrams: 32)
            directUDPSessions[flowKey] = s
            session = s
        }

        directUDPMeta[flowKey] = (request: Data(packet.prefix(ihl + 8)), ihl: ihl, lastActive: now)
        let udpOffset = ihl + 8
        let udpPayload = Data(packet[udpOffset...])
        guard directUDPInFlightWrites < Self.maxDirectUDPInFlightWrites else { return }
        directUDPInFlightWrites += 1
        statsLock.withLock {
            $0.tx &+= UInt64(udpPayload.count)
            $0.pIn &+= 1
            $0.lastTx = now
        }
        session.writeDatagram(udpPayload) { [weak self] _ in
            guard let self else { return }
            self.queue.async {
                if self.directUDPInFlightWrites > 0 {
                    self.directUDPInFlightWrites -= 1
                }
            }
        }
    }

    private func handleDirectUDPReplyLocked(flowKey: String, datagrams: [Data]) {
        guard running, let provider, let meta = directUDPMeta[flowKey] else { return }
        let now = ProcessInfo.processInfo.systemUptime
        directUDPMeta[flowKey] = (request: meta.request, ihl: meta.ihl, lastActive: now)
        var replies: [Data] = []
        var protos: [NSNumber] = []
        var rxTotal: UInt64 = 0
        replies.reserveCapacity(datagrams.count)
        protos.reserveCapacity(datagrams.count)
        for dgram in datagrams {
            if let reply = L3PacketFilterRuntime.wrapIPv4UDPResponse(request: meta.request, ihl: meta.ihl, udpPayload: dgram) {
                replies.append(reply)
                protos.append(Self.protoV4)
                rxTotal &+= UInt64(dgram.count)
            }
        }
        if !replies.isEmpty {
            statsLock.withLock {
                $0.rx &+= rxTotal
                $0.pOut &+= UInt64(replies.count)
                $0.lastRx = now
            }
            provider.packetFlow.writePackets(replies, withProtocols: protos)
        }
    }

    func cancelUDPSession(_ s: NWUDPSession) {
        s.setReadHandler({ _, _ in }, maxDatagrams: 0)
        s.cancel()
    }

    func flushExpiredDirectUDPFlowsLocked() {
        guard !directUDPMeta.isEmpty else { return }
        let now = ProcessInfo.processInfo.systemUptime
        let expired = directUDPMeta.compactMap { (k, v) in (now - v.lastActive >= Self.directUDPIdleTimeout) ? k : nil }
        guard !expired.isEmpty else { return }
        for key in expired {
            directUDPMeta.removeValue(forKey: key)
            if let s = directUDPSessions.removeValue(forKey: key) {
                cancelUDPSession(s)
            }
        }
    }

    private func evictOldestDirectUDPFlowLocked() {
        guard let oldest = directUDPMeta.min(by: { $0.value.lastActive < $1.value.lastActive })?.key else { return }
        directUDPMeta.removeValue(forKey: oldest)
        if let s = directUDPSessions.removeValue(forKey: oldest) {
            cancelUDPSession(s)
        }
    }

    func resetDirectUDPFlowsLocked(releaseCapacity: Bool = false) {
        for (_, s) in directUDPSessions {
            cancelUDPSession(s)
        }
        directUDPSessions.removeAll(keepingCapacity: !releaseCapacity)
        directUDPMeta.removeAll(keepingCapacity: !releaseCapacity)
        directUDPInFlightWrites = 0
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
            if rc == -2 {
                pollL4AndPumpLocked()
                let retryRC = packet.withUnsafeBytes { buf -> Int32 in
                    guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                    return dsvpn_l4_ingest_packet(l4Stack, base, packet.count)
                }
                if retryRC != 0 && retryRC != -2 {
                    closeDirectTCPFlowLocked(flowID: existingID, abort: true)
                }
            } else if rc != 0 {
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

        while directTCPFlows.count >= Self.maxDirectTCPFlows,
              let oldest = directTCPFlows.min(by: { $0.value.lastActive < $1.value.lastActive })?.key {
            closeDirectTCPFlowLocked(flowID: oldest, abort: true)
        }

        let targetHost: String
        if let host {
            guard let resolved = resolveDirectTargetHostLocked(host: host, preferIPv6: false, now: now) else {
                if let rst = L3PacketFilterRuntime.buildTCPRstResponse(request: packet) {
                    localReplies.append(rst)
                    localProtocols.append(Self.protoV4)
                }
                return
            }
            targetHost = resolved
        } else {
            targetHost = Self.ipString(targetIP)
        }

        let flowID = dsvpn_l4_open_tcp(l4Stack, targetIP, targetPort)
        guard flowID != 0 else {
            if let rst = L3PacketFilterRuntime.buildTCPRstResponse(request: packet) {
                localReplies.append(rst)
                localProtocols.append(Self.protoV4)
            }
            return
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
        // Immediately bind the new listening socket to this SYN's 4-tuple before any next SYN in the same batch.
        _ = dsvpn_l4_poll(l4Stack, Int64(now * 1000))
        startDirectTCPReadLocked(flow: flow)
    }

    func startDirectTCPReadLocked(flow: DirectTCPFlow) {
        guard running, !flow.reading, !flow.eofFromServer, flow.pendingToApp.isEmpty else { return }
        flow.reading = true
        let flowID = flow.flowID
        let handleChunk: (Data?, Bool) -> Void = { [weak self] data, isEOF in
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
                        cur.pendingToApp.append(data)
                        self.drainDirectTCPToAppLocked(flow: cur, l4Stack: l4Stack)
                        self.pollL4AndPumpLocked()
                    }
                    if isEOF {
                        cur.eofFromServer = true
                        if cur.pendingToApp.isEmpty {
                            dsvpn_l4_tcp_close(l4Stack, flowID)
                            self.pollL4AndPumpLocked()
                        }
                    } else if cur.pendingToApp.isEmpty {
                        self.startDirectTCPReadLocked(flow: cur)
                    }
                }
            }
        }
        switch flow.transport {
        case .nwTCP(let conn):
            conn.readMinimumLength(1, maximumLength: 65_536) { data, error in
                let isEOF = error != nil || data == nil || data?.isEmpty == true
                handleChunk(data, isEOF)
            }
        case .nwConn(let conn):
            conn.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, isComplete, error in
                let isEOF = isComplete || error != nil || (data == nil || data?.isEmpty == true)
                handleChunk(data, isEOF)
            }
        }
    }

    private func drainDirectTCPToAppLocked(flow: DirectTCPFlow, l4Stack: OpaquePointer) {
        while !flow.pendingToApp.isEmpty {
            let chunkCount = flow.pendingToApp.count
            let written = flow.pendingToApp.withUnsafeBytes { buf -> Int in
                guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                return Int(dsvpn_l4_tcp_send(l4Stack, flow.flowID, base, chunkCount))
            }
            if written <= 0 { break }
            flow.pendingToApp.removeFirst(written)
            if flow.pendingToApp.isEmpty {
                flow.pendingToApp = Data()
            } else if flow.pendingToApp.startIndex >= 4096 {
                flow.pendingToApp = Data(flow.pendingToApp)
            }
        }
        if flow.pendingToApp.isEmpty && flow.eofFromServer {
            dsvpn_l4_tcp_close(l4Stack, flow.flowID)
        }
    }

    func ensureL4ScratchLocked() {
        if l4Scratch.count < 65_536 {
            l4Scratch = [UInt8](repeating: 0, count: 65_536)
        }
    }

    func drainL4RepliesLocked() {
        guard let l4Stack, let provider else { return }
        ensureL4ScratchLocked()
        var replies: [Data] = []
        var protos: [NSNumber] = []
        let bufCap = l4Scratch.count
        while true {
            var count: Int = 0
            let totalBytes = l4Scratch.withUnsafeMutableBufferPointer { buf in
                dsvpn_l4_pop_batch(l4Stack, buf.baseAddress, bufCap, &count)
            }
            if totalBytes <= 0 || count == 0 { break }
            replies.reserveCapacity(replies.count + count)
            protos.reserveCapacity(protos.count + count)
            var pos = 0
            while pos + 2 <= totalBytes {
                let pktLen = Int(l4Scratch[pos]) | (Int(l4Scratch[pos + 1]) << 8)
                pos += 2
                guard pktLen > 0, pos + pktLen <= totalBytes else { break }
                let popped = Data(l4Scratch[pos..<(pos + pktLen)])
                replies.append(popped)
                protos.append((popped[0] >> 4) == 6 ? Self.protoV6 : Self.protoV4)
                pos += pktLen
            }
            if totalBytes < bufCap - 1600 { break }
        }
        if !replies.isEmpty {
            provider.packetFlow.writePackets(replies, withProtocols: protos)
        }
    }

    func pollL4AndPumpLocked() {
        guard running, let l4Stack else { return }
        ensureL4ScratchLocked()
        let nowMs = Int64(ProcessInfo.processInfo.systemUptime * 1000)
        _ = dsvpn_l4_poll(l4Stack, nowMs)

        // 1. Drain smoltcp TX packets back to packetFlow via batch FFI
        drainL4RepliesLocked()

        // 2. Pump App -> Server bytes from smoltcp into NWTCPConnection
        let activeIDs = Array(directTCPFlows.keys)
        let perFlowWriteLimit = isLowMemoryMode ? 65_536 : 131_072
        var totalPendingWriteBytes = directTCPFlows.values.reduce(0) { $0 + $1.pendingWrite.count }
        var needSecondPoll = false
        for flowID in activeIDs {
            guard let flow = directTCPFlows[flowID] else { continue }
            if !flow.pendingToApp.isEmpty {
                drainDirectTCPToAppLocked(flow: flow, l4Stack: l4Stack)
                needSecondPoll = true
                if flow.pendingToApp.isEmpty && !flow.eofFromServer {
                    startDirectTCPReadLocked(flow: flow)
                }
            }
            // Backpressure: cap per-flow (128 KiB / 64 KiB under pressure) and global (2 MiB) write buffers.
            let n: Int
            if flow.pendingWrite.count < perFlowWriteLimit && totalPendingWriteBytes < 2_097_152 {
                let bufCap = l4Scratch.count
                n = l4Scratch.withUnsafeMutableBufferPointer { buf in
                    dsvpn_l4_tcp_recv(l4Stack, flowID, buf.baseAddress, bufCap)
                }
            } else {
                n = 0
            }
            if n > 0 {
                let chunk = Data(l4Scratch.prefix(n))
                flow.pendingWrite.append(chunk)
                totalPendingWriteBytes += n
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
                    flow.writeClose()
                }
            }

            let st = dsvpn_l4_tcp_state(l4Stack, flowID)
            if st <= 0 || (st == 3 && flow.eofFromApp && flow.eofFromServer) {
                closeDirectTCPFlowLocked(flowID: flowID, abort: false)
            }
        }
        if needSecondPoll {
            _ = dsvpn_l4_poll(l4Stack, nowMs)
            drainL4RepliesLocked()
        }
    }

    func flushDirectTCPWriteLocked(flow: DirectTCPFlow) {
        guard running, flow.isRemoteReady, !flow.writing, !flow.pendingWrite.isEmpty else { return }
        let chunk = flow.pendingWrite
        if chunk.count > 16_384 || isLowMemoryMode {
            flow.pendingWrite = Data()
        } else {
            flow.pendingWrite.removeAll(keepingCapacity: true)
        }
        flow.writing = true
        let flowID = flow.flowID
        let onComplete: (Error?) -> Void = { [weak self] error in
            guard let self else { return }
            self.queue.async {
                autoreleasepool {
                    guard let cur = self.directTCPFlows[flowID] else { return }
                    cur.writing = false
                    if error != nil {
                        self.closeDirectTCPFlowLocked(flowID: flowID, abort: true)
                        return
                    }
                    if !cur.pendingWrite.isEmpty {
                        self.flushDirectTCPWriteLocked(flow: cur)
                    } else if cur.eofFromApp {
                        cur.writeClose()
                    } else if !self.policyTransition {
                        self.pollL4AndPumpLocked()
                    }
                }
            }
        }
        switch flow.transport {
        case .nwTCP(let conn):
            conn.write(chunk, completionHandler: onComplete)
        case .nwConn(let conn):
            conn.send(content: chunk, completion: .contentProcessed(onComplete))
        }
    }

    func flushExpiredDirectTCPFlowsLocked() {
        guard !directTCPFlows.isEmpty else { return }
        let now = ProcessInfo.processInfo.systemUptime
        let idleLimit: TimeInterval = isLowMemoryMode ? 60 : 180
        let expired = directTCPFlows.compactMap { (id, flow) in (now - flow.lastActive >= idleLimit) ? id : nil }
        for id in expired {
            closeDirectTCPFlowLocked(flowID: id, abort: true)
        }
    }

    func closeDirectTCPFlowLocked(flowID: UInt64, abort: Bool) {
        guard let flow = directTCPFlows.removeValue(forKey: flowID) else { return }
        directTCPTuples.removeValue(forKey: flow.tupleKey)
        flow.cancel()
        if let l4Stack {
            if abort {
                dsvpn_l4_tcp_abort(l4Stack, flowID)
                drainL4RepliesLocked()
            } else {
                dsvpn_l4_tcp_remove(l4Stack, flowID)
            }
        }
    }

    func resetDirectTCPFlowsLocked(releaseCapacity: Bool = false) {
        let hadFlows = !directTCPFlows.isEmpty
        for (id, flow) in directTCPFlows {
            flow.cancel()
            if let l4Stack {
                dsvpn_l4_tcp_abort(l4Stack, id)
            }
        }
        directTCPFlows.removeAll(keepingCapacity: !releaseCapacity)
        directTCPTuples.removeAll(keepingCapacity: !releaseCapacity)
        if hadFlows {
            drainL4RepliesLocked()
        }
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
            if pendingProxyDNAT[qname] == nil && pendingProxyDNAT.count >= 64,
               let oldest = pendingProxyDNAT.min(by: { ($0.value.first?.queuedAt ?? 0) < ($1.value.first?.queuedAt ?? 0) })?.key,
               let dropped = pendingProxyDNAT.removeValue(forKey: oldest) {
                sendRSTsForDroppedPendingDNATLocked(dropped)
            }
            pendingProxyDNAT[qname] = list
        }

        // P1-01: In strict mode or explicit tls:// DNS, use persistent multiplexed In-Tunnel DoT (853 over WARP).
        // In standard mode, proxy DNS is already encrypted end-to-end inside WireGuard, so direct in-tunnel UDP DNS
        // avoids TCP-over-UDP head-of-line blocking and keeps multi-domain image/web loading snappy.
        if useInTunnelDoT {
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
        let now = ProcessInfo.processInfo.systemUptime
        evictProxyRevDNATIfNeededLocked()
        proxyRevDNAT[ReverseDNATKey(proto: proto, clientPort: srcPort, remoteIP: realIP, remotePort: dstPort)] = (fakeIP: fakeIP, lastUsed: now)
        return copy
    }

    func applyReverseProxyDNATLocked(_ packet: inout Data) {
        guard packet.count >= 24, (packet[0] >> 4) == 4 else { return }
        let ihl = Int(packet[0] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 4 else { return }
        let proto = packet[9]
        if proto == 1 {
            // ICMP Type 3 Code 4 (Fragmentation Needed / PMTUD): rewrite embedded dst IP back to FakeIP
            let inner = ihl + 8
            guard packet.count >= inner + 24, packet[ihl] == 3, packet[ihl + 1] == 4, (packet[inner] >> 4) == 4 else { return }
            let innerIhl = Int(packet[inner] & 0x0F) * 4
            guard innerIhl >= 20, packet.count >= inner + innerIhl + 4 else { return }
            let innerProto = packet[inner + 9]
            guard innerProto == 6 || innerProto == 17 else { return }
            let remoteIP = (UInt32(packet[inner + 16]) << 24) | (UInt32(packet[inner + 17]) << 16) | (UInt32(packet[inner + 18]) << 8) | UInt32(packet[inner + 19])
            let clientPort = (UInt16(packet[inner + innerIhl]) << 8) | UInt16(packet[inner + innerIhl + 1])
            let remotePort = (UInt16(packet[inner + innerIhl + 2]) << 8) | UInt16(packet[inner + innerIhl + 3])
            let revKey = ReverseDNATKey(proto: innerProto, clientPort: clientPort, remoteIP: remoteIP, remotePort: remotePort)
            guard let entry = proxyRevDNAT[revKey] else { return }
            _ = packet.withUnsafeMutableBytes { buf in
                guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return Int32(-1) }
                return dsvpn_l4_rewrite_icmp_v4_pmtud(base, buf.count, entry.fakeIP)
            }
            return
        }
        guard proto == 6 || proto == 17 else { return }
        let srcIP = (UInt32(packet[12]) << 24) | (UInt32(packet[13]) << 16) | (UInt32(packet[14]) << 8) | UInt32(packet[15])
        let srcPort = (UInt16(packet[ihl]) << 8) | UInt16(packet[ihl + 1])
        let dstPort = (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])
        let revKey = ReverseDNATKey(proto: proto, clientPort: dstPort, remoteIP: srcIP, remotePort: srcPort)
        guard let entry = proxyRevDNAT[revKey] else { return }
        let fakeIP = entry.fakeIP
        proxyRevDNAT[revKey] = (fakeIP: fakeIP, lastUsed: ProcessInfo.processInfo.systemUptime)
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
        if req.qtype == 28 {
            if let realV6 = Self.firstAAAARecordIPv6(from: dnsPayload) {
                completeProxyDNSv6ResolutionLocked(qname: req.qname, realIPv6: realV6, handle: handle, toNetwork: &toNetwork)
            } else if let dropped = pendingProxyDNATv6.removeValue(forKey: req.qname) {
                sendRSTsForDroppedPendingDNATv6Locked(dropped)
            }
        } else {
            if let realIP = Self.firstARecordIPv4(from: dnsPayload) {
                completeProxyDNSResolutionLocked(qname: req.qname, realIP: realIP, handle: handle, toNetwork: &toNetwork)
            } else if let dropped = pendingProxyDNAT.removeValue(forKey: req.qname) {
                sendRSTsForDroppedPendingDNATLocked(dropped)
            }
        }
        return true
    }

    func sendRSTsForDroppedPendingDNATLocked(_ packets: [PendingDNATPacket]) {
        guard let provider, !packets.isEmpty else { return }
        var replies: [Data] = []
        var protos: [NSNumber] = []
        for item in packets where item.proto == 6 {
            if let rst = L3PacketFilterRuntime.buildTCPRstResponse(request: item.packet) {
                replies.append(rst)
                protos.append(Self.protoV4)
            }
        }
        if !replies.isEmpty {
            provider.packetFlow.writePackets(replies, withProtocols: protos)
        }
    }

    func sendRSTsForDroppedPendingDNATv6Locked(_ packets: [PendingDNATv6Packet]) {
        guard let provider, !packets.isEmpty else { return }
        var replies: [Data] = []
        var protos: [NSNumber] = []
        for item in packets where item.proto == 6 {
            if let rst = L3PacketFilterRuntime.buildTCPRstResponse(request: item.packet) {
                replies.append(rst)
                protos.append(Self.protoV6)
            }
        }
        if !replies.isEmpty {
            provider.packetFlow.writePackets(replies, withProtocols: protos)
        }
    }

    func flushExpiredProxyDNATLocked() {
        let now = ProcessInfo.processInfo.systemUptime
        inFlightProxyDNS = inFlightProxyDNS.filter { now - $0.value.sentAt < 4.0 }
        let expiredHosts = pendingProxyDNAT.compactMap { (k, v) in (v.first.map { now - $0.queuedAt >= 4.0 } ?? true) ? k : nil }
        for h in expiredHosts {
            if let dropped = pendingProxyDNAT.removeValue(forKey: h) {
                sendRSTsForDroppedPendingDNATLocked(dropped)
            }
        }
        let expiredHostsV6 = pendingProxyDNATv6.compactMap { (k, v) in (v.first.map { now - $0.queuedAt >= 4.0 } ?? true) ? k : nil }
        for h in expiredHostsV6 {
            if let dropped = pendingProxyDNATv6.removeValue(forKey: h) {
                sendRSTsForDroppedPendingDNATv6Locked(dropped)
            }
        }
    }

    func enqueueInTunnelProxyDNSLocked(qname: String, qtype: UInt16 = 1, handle: OpaquePointer, outgoing: inout [Data]) {
        let now = ProcessInfo.processInfo.systemUptime
        let alreadyQuerying = inFlightProxyDNS.values.contains { $0.qname == qname && $0.qtype == qtype && now - $0.sentAt < 1.0 }
        guard !alreadyQuerying, let account = currentAccount,
              let queryPkt = buildProxyDNSQueryPacket(qname: qname, qtype: qtype, srcIPString: account.ipv4) else { return }
        let cap = scratchOut.count
        let res = queryPkt.pkt.withUnsafeBytes { srcBuf -> DSVPNL3Result in
            guard let base = srcBuf.bindMemory(to: UInt8.self).baseAddress else { return DSVPNL3Result(action: DSVPN_L3_ERR, len: 0) }
            return scratchOut.withUnsafeMutableBufferPointer { dstBuf in
                dsvpn_l3_encapsulate(handle, base, queryPkt.pkt.count, dstBuf.baseAddress, cap)
            }
        }
        if res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 {
            outgoing.append(Data(scratchOut.prefix(res.len)))
            inFlightProxyDNS[queryPkt.txID] = (qname: qname, qtype: qtype, srcPort: queryPkt.srcPort, sentAt: now)
        }
    }

    func completeProxyDNSResolutionLocked(qname: String, realIP: UInt32, handle: OpaquePointer, toNetwork: inout [Data]) {
        let now = ProcessInfo.processInfo.systemUptime
        evictProxyDNSCacheIfNeededLocked(now: now)
        proxyDNSCache[qname] = (realIP, now + 120)
        if let queued = pendingProxyDNAT.removeValue(forKey: qname) {
            let cap = scratchOut.count
            var flushedBytes: UInt64 = 0
            var flushedCount: UInt64 = 0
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

    func cacheDirectDNSAnswersLocked(qname: String, dnsPayload: Data, now: TimeInterval) {
        if let ipStr = Self.firstARecordIPString(from: dnsPayload) {
            evictDirectDNSCacheIfNeededLocked(now: now)
            directDNSCache[qname] = (ipStr, now + 60)
        }
        if let ip6Str = Self.firstAAAARecordIPString(from: dnsPayload) {
            evictDirectDNSv6CacheIfNeededLocked(now: now)
            directDNSv6Cache[qname] = (ip6Str, now + 60)
        }
    }

    func resolveDirectTargetHostLocked(host: String, preferIPv6: Bool, now: TimeInterval) -> String? {
        let staleHorizon = Self.directDNSStaleGraceSeconds
        if preferIPv6 {
            if let v6 = directDNSv6Cache[host], v6.expiresAt > now { return v6.ip }
            if let v4 = directDNSCache[host], v4.expiresAt > now { return v4.ip }
            if let v6 = directDNSv6Cache[host], v6.expiresAt + staleHorizon > now { return v6.ip }
            if let v4 = directDNSCache[host], v4.expiresAt + staleHorizon > now { return v4.ip }
        } else {
            if let v4 = directDNSCache[host], v4.expiresAt > now { return v4.ip }
            if let v4 = directDNSCache[host], v4.expiresAt + staleHorizon > now { return v4.ip }
        }
        // In strict privacy mode, never fall back to raw hostname (prevents ISP plaintext DNS).
        return privacyMode == .strict ? nil : host
    }

    func evictDirectDNSCacheIfNeededLocked(now: TimeInterval) {
        guard directDNSCache.count >= 512 else { return }
        let staleHorizon = Self.directDNSStaleGraceSeconds
        directDNSCache = directDNSCache.filter { $0.value.expiresAt + staleHorizon > now }
        guard directDNSCache.count >= 512 else { return }
        let dropCount = max(1, directDNSCache.count / 4)
        for key in directDNSCache.sorted(by: { $0.value.expiresAt < $1.value.expiresAt }).prefix(dropCount).map(\.key) {
            directDNSCache.removeValue(forKey: key)
        }
    }

    func evictDirectDNSv6CacheIfNeededLocked(now: TimeInterval) {
        guard directDNSv6Cache.count >= 512 else { return }
        let staleHorizon = Self.directDNSStaleGraceSeconds
        directDNSv6Cache = directDNSv6Cache.filter { $0.value.expiresAt + staleHorizon > now }
        guard directDNSv6Cache.count >= 512 else { return }
        let dropCount = max(1, directDNSv6Cache.count / 4)
        for key in directDNSv6Cache.sorted(by: { $0.value.expiresAt < $1.value.expiresAt }).prefix(dropCount).map(\.key) {
            directDNSv6Cache.removeValue(forKey: key)
        }
    }

    func evictProxyDNSCacheIfNeededLocked(now: TimeInterval) {
        guard proxyDNSCache.count >= 512 else { return }
        proxyDNSCache = proxyDNSCache.filter { $0.value.expiresAt > now }
        guard proxyDNSCache.count >= 512 else { return }
        let dropCount = max(1, proxyDNSCache.count / 4)
        for key in proxyDNSCache.sorted(by: { $0.value.expiresAt < $1.value.expiresAt }).prefix(dropCount).map(\.key) {
            proxyDNSCache.removeValue(forKey: key)
        }
    }

    func evictProxyRevDNATIfNeededLocked() {
        guard proxyRevDNAT.count >= 2048 else { return }
        let dropCount = max(1, proxyRevDNAT.count / 4)
        for key in proxyRevDNAT.sorted(by: { $0.value.lastUsed < $1.value.lastUsed }).prefix(dropCount).map(\.key) {
            proxyRevDNAT.removeValue(forKey: key)
        }
    }

    func resetProxyDNATLocked(releaseCapacity: Bool = false) {
        let keep = !releaseCapacity
        proxyDNSCache.removeAll(keepingCapacity: keep)
        inFlightProxyDNS.removeAll(keepingCapacity: keep)
        inFlightProxyDoH.removeAll(keepingCapacity: keep)
        pendingProxyDNAT.removeAll(keepingCapacity: keep)
        proxyRevDNAT.removeAll(keepingCapacity: keep)
        directDNSCache.removeAll(keepingCapacity: keep)
        directDNSv6Cache.removeAll(keepingCapacity: keep)
        sniCheckedFlows.removeAll(keepingCapacity: keep)
        sniCheckedOrder.removeAll(keepingCapacity: keep)
        sniReassemblyTCP.removeAll(keepingCapacity: keep)
        sniReassemblyQUIC.removeAll(keepingCapacity: keep)
        resetPhase2StateLocked(releaseCapacity: releaseCapacity)
    }

    private func buildProxyDNSQueryPacket(qname: String, qtype: UInt16 = 1, srcIPString: String) -> (pkt: Data, txID: UInt16, srcPort: UInt16)? {
        let octets = srcIPString.split(separator: ".").compactMap { UInt8($0) }
        guard octets.count == 4 else { return nil }
        nextProxyDNSTxID = nextProxyDNSTxID &+ 1; if nextProxyDNSTxID == 0 { nextProxyDNSTxID = 1 }
        nextProxyDNSPort = nextProxyDNSPort >= 60000 ? 45000 : (nextProxyDNSPort &+ 1)
        let txID = nextProxyDNSTxID
        let srcPort = nextProxyDNSPort

        guard let dns = buildDNSQueryPayload(qname: qname, qtype: qtype, txID: txID) else { return nil }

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

    private static func firstAAAARecordIPString(from dnsPayload: Data) -> String? {
        guard let bytes = firstAAAARecordIPv6(from: dnsPayload), bytes.count == 16 else { return nil }
        var addr = in6_addr()
        _ = withUnsafeMutableBytes(of: &addr) { dst in
            bytes.copyBytes(to: dst)
        }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else { return nil }
        return String(cString: buf)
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

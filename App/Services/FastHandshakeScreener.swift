import Darwin
import DSVPNL3
import Foundation

/// Ultra-fast single-process concurrent WireGuard / AmneziaWG UDP handshake screener powered by Rust BoringTun.
/// Probes up to 64 candidate endpoints simultaneously in a single `poll()` loop (~1.5s total) and returns
/// cryptographically verified Cloudflare WARP endpoints sorted by authentic UDP handshake RTT.
enum FastHandshakeScreener {
    struct Match: Sendable {
        let endpoint: WARPEndpoint
        let rttMS: Int
        let retried: Bool
    }

    struct ScreeningUnavailableError: LocalizedError, Sendable {
        let errnoCode: Int32
        var errorDescription: String? {
            "当前网络未就绪或未授予网络权限（UDP errno \(errnoCode)）"
        }
    }

    // Matches WARPConfiguration.awgOptions: jc=6, jmin=10, jmax=50, i1=<r 2><b 0x8580...>
    private static let awgI1Suffix: [UInt8] = [
        0x85, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x06, 0x69, 0x63, 0x6c, 0x6f, 0x75,
        0x64, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01,
        0x00, 0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
        0x00, 0x00, 0x10, 0x5a, 0x00, 0x04, 0x4d, 0x58,
        0x37, 0x37
    ]

    private final class Slot {
        let endpoint: WARPEndpoint
        let fd: Int32
        let handle: OpaquePointer
        let initPacket: [UInt8]
        let firstSentAt: TimeInterval
        var retrySentAt: TimeInterval?
        var verifiedRTT: Int?

        var retried: Bool { retrySentAt != nil }

        init(endpoint: WARPEndpoint, fd: Int32, handle: OpaquePointer, initPacket: [UInt8], sentAt: TimeInterval) {
            self.endpoint = endpoint
            self.fd = fd
            self.handle = handle
            self.initPacket = initPacket
            self.firstSentAt = sentAt
        }

        deinit {
            Darwin.close(fd)
            dsvpn_l3_free(handle)
        }
    }

    /// Screens a wave of candidate endpoints concurrently via authentic Noise_IK WireGuard/AWG handshakes.
    static func screen(
        endpoints: [WARPEndpoint],
        account: WARPAccount,
        timeout: TimeInterval = 1.8,
        maxWinners: Int = 12,
        bindInterface: String? = nil
    ) async throws -> [Match] {
        guard !endpoints.isEmpty else { return [] }
        guard let privData = Data(base64Encoded: account.privateKey), privData.count == 32,
              let pubData = Data(base64Encoded: account.peerPublicKey), pubData.count == 32 else {
            return []
        }

        return try await Task.detached(priority: .userInitiated) {
            try Task.checkCancellation()
            let r0: UInt8 = account.reserved.count == 3 ? account.reserved[0] : 0
            let r1: UInt8 = account.reserved.count == 3 ? account.reserved[1] : 0
            let r2: UInt8 = account.reserved.count == 3 ? account.reserved[2] : 0
            let ifIndex: UInt32 = bindInterface.flatMap { name in
                let idx = if_nametoindex(name)
                return idx > 0 ? idx : nil
            } ?? 0

            var slots: [Slot] = []
            slots.reserveCapacity(endpoints.count)
            var scratch = [UInt8](repeating: 0, count: 2048)
            var attemptedCount = 0
            var lastSocketErrno: Int32 = 0

            let startUptime = ProcessInfo.processInfo.systemUptime

            for endpoint in endpoints {
                guard endpoint.kind == .wg || endpoint.kind == .awg else { continue }
                attemptedCount += 1
                let sockResult = makeConnectedUDPSocket(host: endpoint.host, port: UInt16(endpoint.port), isIPv6: endpoint.family == .ipv6, ifIndex: ifIndex)
                guard let fd = sockResult.fd else {
                    if sockResult.errnoCode != 0 { lastSocketErrno = sockResult.errnoCode }
                    continue
                }
                let index = UInt32.random(in: 1...0x00FF_FFFF)
                let handlePtr: OpaquePointer? = privData.withUnsafeBytes { privBuf in
                    pubData.withUnsafeBytes { pubBuf in
                        guard let privBase = privBuf.bindMemory(to: UInt8.self).baseAddress,
                              let pubBase = pubBuf.bindMemory(to: UInt8.self).baseAddress else { return nil }
                        return dsvpn_l3_new(privBase, pubBase, 0, index, r0, r1, r2)
                    }
                }
                guard let handle = handlePtr else {
                    Darwin.close(fd)
                    continue
                }
                let cap = scratch.count
                let res = scratch.withUnsafeMutableBufferPointer { buf in
                    dsvpn_l3_force_handshake(handle, buf.baseAddress, cap)
                }
                guard res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 else {
                    dsvpn_l3_free(handle)
                    Darwin.close(fd)
                    continue
                }
                let initPkt = Array(scratch.prefix(res.len))
                let sentAt = ProcessInfo.processInfo.systemUptime
                sendInitiation(fd: fd, kind: endpoint.kind, initPacket: initPkt)
                slots.append(Slot(endpoint: endpoint, fd: fd, handle: handle, initPacket: initPkt, sentAt: sentAt))
                if slots.count % 4 == 0 {
                    Darwin.usleep(200)
                }
            }

            if slots.isEmpty {
                if attemptedCount > 0 && lastSocketErrno != 0 {
                    throw ScreeningUnavailableError(errnoCode: lastSocketErrno)
                }
                return []
            }

            let deadline = startUptime + max(0.8, timeout)
            let retryAt = startUptime + min(0.85, timeout * 0.45)
            var graceDeadline: TimeInterval?
            var winnersCount = 0
            var recvBuf = [UInt8](repeating: 0, count: 2048)
            var outBuf = [UInt8](repeating: 0, count: 2048)
            var pfds = [pollfd]()
            pfds.reserveCapacity(slots.count)
            var activeIndices = [Int]()
            activeIndices.reserveCapacity(slots.count)

            while true {
                try Task.checkCancellation()
                let now = ProcessInfo.processInfo.systemUptime
                if now >= deadline { break }
                if let g = graceDeadline, now >= g { break }

                pfds.removeAll(keepingCapacity: true)
                activeIndices.removeAll(keepingCapacity: true)

                for (i, slot) in slots.enumerated() where slot.verifiedRTT == nil {
                    if slot.retrySentAt == nil && now >= retryAt {
                        slot.retrySentAt = now
                        sendInitiation(fd: slot.fd, kind: slot.endpoint.kind, initPacket: slot.initPacket)
                    }
                    pfds.append(pollfd(fd: slot.fd, events: Int16(POLLIN), revents: 0))
                    activeIndices.append(i)
                }

                if pfds.isEmpty { break }

                let remainingMS = Int32(max(10, min(60, (deadline - now) * 1000)))
                let ready = pfds.withUnsafeMutableBufferPointer { buf in
                    Darwin.poll(buf.baseAddress, nfds_t(buf.count), remainingMS)
                }
                if ready <= 0 { continue }

                let recvNow = ProcessInfo.processInfo.systemUptime
                for (pIdx, pfd) in pfds.enumerated() where (pfd.revents & Int16(POLLIN)) != 0 {
                    let slot = slots[activeIndices[pIdx]]
                    let n = recvBuf.withUnsafeMutableBufferPointer { buf in
                        Darwin.recv(slot.fd, buf.baseAddress, buf.count, 0)
                    }
                    guard n >= 92 else { continue }
                    // WireGuard Handshake Response message type is 2 in byte 0.
                    guard recvBuf[0] == 2 else { continue }

                    let outCap = outBuf.count
                    let dec = recvBuf.withUnsafeBufferPointer { srcBuf in
                        outBuf.withUnsafeMutableBufferPointer { dstBuf in
                            dsvpn_l3_decapsulate(slot.handle, srcBuf.baseAddress, n, dstBuf.baseAddress, outCap)
                        }
                    }
                    if dec.action != DSVPN_L3_ERR {
                        // Never misclassify a late 1st-packet reply right after retry as a fake low RTT.
                        let elapsedSec: TimeInterval
                        if let retryAt = slot.retrySentAt {
                            let sinceRetry = recvNow - retryAt
                            elapsedSec = sinceRetry < 0.045 ? (recvNow - slot.firstSentAt) : sinceRetry
                        } else {
                            elapsedSec = recvNow - slot.firstSentAt
                        }
                        let rtt = max(1, Int(elapsedSec * 1000))
                        slot.verifiedRTT = rtt
                        winnersCount += 1
                        if winnersCount >= maxWinners && graceDeadline == nil {
                            graceDeadline = recvNow + 0.15
                        }
                    }
                }
            }

            // Always rank first-try (non-retried) low-RTT nodes strictly ahead of retried nodes.
            return slots.compactMap { slot -> Match? in
                guard let rtt = slot.verifiedRTT else { return nil }
                return Match(endpoint: slot.endpoint, rttMS: rtt, retried: slot.retried)
            }.sorted {
                if $0.retried != $1.retried { return !$0.retried }
                return $0.rttMS < $1.rttMS
            }
        }.value
    }

    private static func makeConnectedUDPSocket(host: String, port: UInt16, isIPv6: Bool, ifIndex: UInt32) -> (fd: Int32?, errnoCode: Int32) {
        let family: Int32 = isIPv6 ? AF_INET6 : AF_INET
        let fd = Darwin.socket(family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return (nil, errno) }

        // Non-blocking + prevent SIGPIPE
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        if ifIndex > 0 {
            var idx = ifIndex
            if isIPv6 {
                _ = setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
            } else {
                _ = setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
            }
        }

        let connected: Int32
        if isIPv6 {
            var addr = sockaddr_in6()
            addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            addr.sin6_family = sa_family_t(AF_INET6)
            addr.sin6_port = port.bigEndian
            guard inet_pton(AF_INET6, host, &addr.sin6_addr) == 1 else {
                Darwin.close(fd)
                return (nil, EINVAL)
            }
            connected = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        } else {
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else {
                Darwin.close(fd)
                return (nil, EINVAL)
            }
            connected = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }

        if connected != 0 && errno != EINPROGRESS {
            let err = errno
            Darwin.close(fd)
            return (nil, err)
        }
        return (fd, 0)
    }

    private static func sendInitiation(fd: Int32, kind: WARPProtocol, initPacket: [UInt8]) {
        if kind == .awg {
            var i1 = [UInt8]()
            i1.reserveCapacity(2 + awgI1Suffix.count)
            i1.append(UInt8.random(in: 0...255))
            i1.append(UInt8.random(in: 0...255))
            i1.append(contentsOf: awgI1Suffix)
            _ = i1.withUnsafeBytes { buf in Darwin.send(fd, buf.baseAddress, buf.count, 0) }
            for _ in 0..<6 {
                let len = Int.random(in: 10...50)
                var junk = [UInt8](repeating: 0, count: len)
                for j in 0..<len { junk[j] = UInt8.random(in: 0...255) }
                _ = junk.withUnsafeBytes { buf in Darwin.send(fd, buf.baseAddress, buf.count, 0) }
            }
        }
        _ = initPacket.withUnsafeBytes { buf in Darwin.send(fd, buf.baseAddress, buf.count, 0) }
    }
}

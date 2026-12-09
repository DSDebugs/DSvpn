import Darwin
import DSVPNL3
import Foundation
import NetworkExtension
import os

// MARK: - iOS Memory Pressure Protection (50 MB Jetsam Guard) & Double-Hop QUIC Guard

extension NativeL3Tunnel {
    /// Monitors iOS Jetsam memory pressure events on the tunnel serial queue and proactively
    /// shrinks Swift + Rust smoltcp TCP buffers, FakeIP pools, and DNS/NAT caches before OS termination.
    func startMemoryPressureMonitorLocked() {
        stopMemoryPressureMonitorLocked()
        let source = DispatchSource.makeMemoryPressureSource(eventMask: [.warning, .critical], queue: queue)
        source.setEventHandler { [weak self] in
            guard let self, self.running else { return }
            let event = source.data
            let isCritical = event.contains(.critical)
            self.handleMemoryPressureLocked(isCritical: isCritical)
        }
        source.resume()
        memoryPressureSource = source
    }

    func stopMemoryPressureMonitorLocked() {
        memoryPressureSource?.cancel()
        memoryPressureSource = nil
    }

    /// Reclaims Swift + Rust L4 flows in lockstep, preserving the persistent In-Tunnel DoT session
    /// unless idle under critical pressure.
    func handleMemoryPressureLocked(isCritical: Bool) {
        let maxDirectTCP: Int = isCritical ? 16 : 64
        let maxDoubleHop: Int = isCritical ? 8 : 32
        let maxFakeIPs: Int = isCritical ? 256 : 1024
        let maxLogs: Int = isCritical ? 20 : 60
        let maxDirectUDP: Int = isCritical ? 16 : 64

        // 0. Downshift Rust smoltcp TCP buffer size (64 KiB -> 16 KiB) for new connections under memory pressure.
        if let appStack = l4Stack {
            dsvpn_l4_set_low_memory(appStack, 1)
            _ = dsvpn_l4_purge_under_pressure(appStack, maxDirectTCP + maxDoubleHop)
        }
        if let tunnelStack = inTunnelStack {
            dsvpn_l4_set_low_memory(tunnelStack, 1)
            _ = dsvpn_l4_purge_under_pressure(tunnelStack, maxDoubleHop + 1)
        }

        // 1. Evict oldest direct TCP flows in Swift+Rust lockstep so no NWTCPConnection/NWConnection leaks.
        if directTCPFlows.count > maxDirectTCP {
            let sorted = directTCPFlows.values.sorted { $0.lastActive < $1.lastActive }
            let excess = directTCPFlows.count - maxDirectTCP
            for flow in sorted.prefix(excess) {
                closeDirectTCPFlowLocked(flowID: flow.flowID, abort: true)
            }
        }

        // 2. Evict oldest double-hop flows in Swift+Rust lockstep (releases inTunnelLocalPorts; never touches DoT flow).
        if doubleHopFlows.count > maxDoubleHop {
            let sorted = doubleHopFlows.values.sorted { $0.lastActive < $1.lastActive }
            let excess = doubleHopFlows.count - maxDoubleHop
            for flow in sorted.prefix(excess) {
                doubleHopFlows.removeValue(forKey: flow.appFlowID)
                doubleHopTuples.removeValue(forKey: flow.tupleKey)
                if let appStack = l4Stack {
                    dsvpn_l4_tcp_abort(appStack, flow.appFlowID)
                }
                if let tunnelStack = inTunnelStack {
                    dsvpn_l4_tcp_abort(tunnelStack, flow.exitFlowID)
                }
                releaseInTunnelPortLocked(flow.localPort)
            }
        }

        // 3. Evict excess direct UDP NAT sessions.
        while directUDPSessions.count > maxDirectUDP {
            if let oldestKey = directUDPMeta.min(by: { $0.value.lastActive < $1.value.lastActive })?.key {
                directUDPSessions.removeValue(forKey: oldestKey)?.cancel()
                directUDPMeta.removeValue(forKey: oldestKey)
            } else {
                break
            }
        }

        // 4. Shrink DNS / SNI / DNAT caches and tear down idle DoT session only when truly idle.
        if isCritical {
            directDNSCache.removeAll(keepingCapacity: false)
            proxyDNSCache.removeAll(keepingCapacity: false)
            proxyDNSv6Cache.removeAll(keepingCapacity: false)
            sniCheckedFlows.removeAll(keepingCapacity: false)
            pendingProxyDNAT.removeAll(keepingCapacity: false)
            pendingProxyDNATv6.removeAll(keepingCapacity: false)
            if let session = inTunnelDoTSession,
               session.queuedQueries.isEmpty && session.inFlightByTxID.isEmpty {
                teardownPersistentDoTSessionLocked(fallbackPending: false)
            }
        } else {
            let now = ProcessInfo.processInfo.systemUptime
            directDNSCache = directDNSCache.filter { $0.value.expiresAt > now }
            proxyDNSCache = proxyDNSCache.filter { $0.value.expiresAt > now }
            proxyDNSv6Cache = proxyDNSv6Cache.filter { $0.value.expiresAt > now }
            if sniCheckedFlows.count > 256 {
                sniCheckedFlows.removeAll(keepingCapacity: false)
            }
        }

        if let filter = filterLock.withLock({ $0 }) {
            _ = filter.trimUnderPressure(maxFakeIPs: maxFakeIPs, maxLogs: maxLogs)
        }
    }

    /// Detects IPv4 or IPv6 UDP packets targeting port 443 (QUIC / HTTP/3).
    /// Dropped in double-hop mode when `exitProxyBlockQuicUDP` is enabled so apps cleanly fall back
    /// to TCP/443 HTTPS through the SOCKS5 exit proxy, eliminating TCP/UDP IP exit split.
    func isQuicUDP443Packet(_ packet: Data) -> Bool {
        guard packet.count >= 28 else { return false }
        let version = packet[0] >> 4
        if version == 4 {
            guard packet[9] == 17 else { return false }
            let ihl = Int(packet[0] & 0x0F) * 4
            guard ihl >= 20, packet.count >= ihl + 8 else { return false }
            let dstPort = (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])
            return dstPort == 443
        } else if version == 6 {
            guard packet.count >= 48, packet[6] == 17 else { return false }
            let dstPort = (UInt16(packet[42]) << 8) | UInt16(packet[43])
            return dstPort == 443
        }
        return false
    }
}

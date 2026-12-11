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
        source.setEventHandler { [weak self, weak source] in
            guard let self, let source, self.running else { return }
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
        let maxFakeIPs: Int = isCritical ? 256 : 1024
        let maxLogs: Int = isCritical ? 20 : 60
        let maxDirectUDP: Int = isCritical ? 16 : 64
        let maxRevDNAT: Int = isCritical ? 128 : 512

        isLowMemoryMode = true
        lastMemoryPressureUptime = ProcessInfo.processInfo.systemUptime

        // 1. Evict oldest direct TCP flows in Swift first (cancels NWTCPConnection/NWConnection AND aborts Rust socket in lockstep).
        if directTCPFlows.count > maxDirectTCP {
            let sorted = directTCPFlows.values.sorted { $0.lastActive < $1.lastActive }
            let excess = directTCPFlows.count - maxDirectTCP
            for flow in sorted.prefix(excess) {
                closeDirectTCPFlowLocked(flowID: flow.flowID, abort: true)
            }
        }

        // 2. Evict excess direct UDP NAT sessions (clear readHandler before cancel to break retain cycles).
        while directUDPSessions.count > maxDirectUDP {
            if let oldestKey = directUDPMeta.min(by: { $0.value.lastActive < $1.value.lastActive })?.key {
                if let s = directUDPSessions.removeValue(forKey: oldestKey) {
                    cancelUDPSession(s)
                }
                directUDPMeta.removeValue(forKey: oldestKey)
            } else {
                break
            }
        }

        // 3. Shrink DNS / SNI / DNAT / Reverse-DNAT caches and tear down idle DoT session before purging Rust stacks.
        if isCritical {
            directDNSCache.removeAll(keepingCapacity: false)
            directDNSv6Cache.removeAll(keepingCapacity: false)
            directDNSPacketCache.removeAll(keepingCapacity: false)
            proxyDNSCache.removeAll(keepingCapacity: false)
            proxyDNSv6Cache.removeAll(keepingCapacity: false)
            sniCheckedFlows.removeAll(keepingCapacity: false)
            sniCheckedOrder.removeAll(keepingCapacity: false)
            sniReassemblyTCP.removeAll(keepingCapacity: false)
            sniReassemblyQUIC.removeAll(keepingCapacity: false)
            pendingProxyDNAT.removeAll(keepingCapacity: false)
            pendingProxyDNATv6.removeAll(keepingCapacity: false)
            if let session = inTunnelDoTSession,
               session.queuedQueries.isEmpty && session.inFlightByTxID.isEmpty {
                teardownPersistentDoTSessionLocked(fallbackPending: false)
            }
        } else {
            let now = ProcessInfo.processInfo.systemUptime
            directDNSCache = directDNSCache.filter { $0.value.expiresAt > now }
            directDNSv6Cache = directDNSv6Cache.filter { $0.value.expiresAt > now }
            directDNSPacketCache = directDNSPacketCache.filter { $0.value.expiresAt > now }
            proxyDNSCache = proxyDNSCache.filter { $0.value.expiresAt > now }
            proxyDNSv6Cache = proxyDNSv6Cache.filter { $0.value.expiresAt > now }
            if sniCheckedFlows.count > 256 {
                sniCheckedFlows.removeAll(keepingCapacity: false)
                sniCheckedOrder.removeAll(keepingCapacity: false)
            }
        }

        if proxyRevDNAT.count > maxRevDNAT {
            let dropCount = proxyRevDNAT.count - maxRevDNAT
            for key in proxyRevDNAT.sorted(by: { $0.value.lastUsed < $1.value.lastUsed }).prefix(dropCount).map(\.key) {
                proxyRevDNAT.removeValue(forKey: key)
            }
        }
        if proxyRevDNATv6.count > maxRevDNAT {
            let dropCount = proxyRevDNATv6.count - maxRevDNAT
            for key in proxyRevDNATv6.sorted(by: { $0.value.lastUsed < $1.value.lastUsed }).prefix(dropCount).map(\.key) {
                proxyRevDNATv6.removeValue(forKey: key)
            }
        }

        // Shrink empty Swift TCP flow buffers on surviving flows so peak write capacity is returned to the heap.
        for flow in directTCPFlows.values {
            if flow.pendingWrite.isEmpty { flow.pendingWrite = Data() }
            if flow.pendingToApp.isEmpty { flow.pendingToApp = Data() }
        }

        // 4. Downshift Rust smoltcp per-direction TCP buffer (32 KiB -> 16 KiB; 64 KiB -> 32 KiB per flow) and purge closed/orphaned sockets.
        if let appStack = l4Stack {
            dsvpn_l4_set_low_memory(appStack, 1)
            _ = dsvpn_l4_purge_under_pressure(appStack, maxDirectTCP)
            let orphanedIDs = directTCPFlows.keys.filter { dsvpn_l4_tcp_state(appStack, $0) <= 0 }
            for flowID in orphanedIDs {
                closeDirectTCPFlowLocked(flowID: flowID, abort: true)
            }
            drainL4RepliesLocked()
        }
        if let tunnelStack = inTunnelStack {
            dsvpn_l4_set_low_memory(tunnelStack, 1)
            let keepInTunnel = inTunnelDoTSession == nil ? 0 : 1
            _ = dsvpn_l4_purge_under_pressure(tunnelStack, keepInTunnel)
            if let session = inTunnelDoTSession, !session.closed,
               dsvpn_l4_tcp_state(tunnelStack, session.exitFlowID) <= 0 {
                teardownPersistentDoTSessionLocked(fallbackPending: true)
            }
        }

        if let filter = filterLock.withLock({ $0 }) {
            _ = filter.trimUnderPressure(maxFakeIPs: maxFakeIPs, maxLogs: maxLogs)
        }
    }

    /// Automatically exits low-memory downshift after 60s without new Jetsam pressure events.
    func checkLowMemoryRecoveryLocked() {
        guard isLowMemoryMode else { return }
        let now = ProcessInfo.processInfo.systemUptime
        guard now - lastMemoryPressureUptime >= 60.0 else { return }
        isLowMemoryMode = false
        if let st = l4Stack { dsvpn_l4_set_low_memory(st, 0) }
        if let st = inTunnelStack { dsvpn_l4_set_low_memory(st, 0) }
    }
}

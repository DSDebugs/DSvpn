import Foundation
import NetworkExtension

enum TunnelNetworkSettings {
    /// Builds NEPacketTunnelNetworkSettings for Native L3 (Rust BoringTun) mode.
    /// Uses Cloudflare WARP's real assigned interface IPv4/IPv6 and kernel-level excludedRoutes for split routing.
    static func makeNativeL3(endpoint: WARPEndpoint, account: WARPAccount, mtu: Int, preferences: UserSettings = UserSettings(),
        systemDNS: [String] = [], additionalEndpoints: [WARPEndpoint] = [], preloadedCompiled: CompiledPacketFilter? = nil,
        dynamicDirectIPv4s: [IPv4CIDR] = []) throws -> NEPacketTunnelNetworkSettings {
        guard endpoint.isValid, additionalEndpoints.allSatisfy(\.isValid) else { throw WARPError.message("无效的隧道端点。") }
        guard !account.ipv4.isEmpty else { throw WARPError.message("WARP 账号缺少有效的 IPv4 隧道地址。") }
        let transport = endpoint.transportEndpoint
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: transport.host)
        settings.mtu = NSNumber(value: mtu)

        let v4 = NEIPv4Settings(addresses: [account.ipv4], subnetMasks: ["255.255.255.255"])
        let compiledSplit = preferences.routing.mode == .split ? (preloadedCompiled ?? SplitRuleStore.shared.loadCompiled()) : nil
        let effectiveFinal = compiledSplit?.finalAction ?? .proxy

        let customIPsForRoutes = ((try? preferences.dnsServers()) ?? []).compactMap { entry -> String? in
            guard let url = URLComponents(string: entry), let host = url.host else { return nil }
            let clean = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            return IPAddressFamily.allCases.contains(where: { $0.contains(clean) }) ? clean : nil
        }
        let activeDNSServers = customIPsForRoutes.isEmpty
            ? (preferences.addressFamily == .ipv6 ? ["2606:4700:4700::1111", "1.1.1.1"] : ["1.1.1.1", "1.0.0.1"])
            : customIPsForRoutes

        var v4Excluded: [NEIPv4Route] = CNExcludedRoutes.lanRoutes() + [
            NEIPv4Route(destinationAddress: "223.5.5.5", subnetMask: "255.255.255.255"),
            NEIPv4Route(destinationAddress: "119.29.29.29", subnetMask: "255.255.255.255")
        ]
        if preferences.routing.mode == .split, let compiledSplit, effectiveFinal == .direct {
            // Blacklist mode (FINAL == DIRECT): only route proxy/reject IP rules + tunnel DNS into the tunnel.
            var included: [NEIPv4Route] = []
            for server in activeDNSServers where IPAddressFamily.ipv4.contains(server) {
                included.append(NEIPv4Route(destinationAddress: server, subnetMask: "255.255.255.255"))
            }
            included.append(contentsOf: compiledSplit.proxyIPv4.map(\.neIPv4Route))
            included.append(contentsOf: compiledSplit.rejectIPv4.map(\.neIPv4Route))
            v4.includedRoutes = included.isEmpty ? [NEIPv4Route(destinationAddress: "1.1.1.1", subnetMask: "255.255.255.255")] : included
        } else {
            v4.includedRoutes = preferences.doNotSetDNS
                ? [NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "128.0.0.0"), NEIPv4Route(destinationAddress: "128.0.0.0", subnetMask: "128.0.0.0")]
                : [NEIPv4Route.default()]
            if preferences.routing.mode == .split {
                if compiledSplit != nil {
                    // Scheme C (static domestic fallback) + Scheme A (dynamic learned IPs).
                    // Static CN CIDRs are capped to the 100 largest blocks (/10-/12 first) so pure-IP
                    // domestic traffic still goes direct; dynamic IPs refine small/new allocations.
                    // Budget: 7 LAN + 2 DNS + 100 CN + <=235 dynamic ≈ 344 <= 350 kernel limit.
                    v4Excluded.append(contentsOf: CNExcludedRoutes.cnRoutes(limit: 100))
                    v4Excluded.append(contentsOf: dynamicDirectIPv4s.map(\.neIPv4Route))
                } else {
                    v4Excluded = CNExcludedRoutes.splitRoutes(for: preferences.routing.region)
                }
            }
        }
        var v6Excluded: [NEIPv6Route] = []

        var seen = Set<String>()
        for server in ([endpoint] + additionalEndpoints).map(\.transportEndpoint) where seen.insert(server.host).inserted {
            if server.family == .ipv6 {
                v6Excluded.append(NEIPv6Route(destinationAddress: server.host, networkPrefixLength: 128))
            } else {
                v4Excluded.append(NEIPv4Route(destinationAddress: server.host, subnetMask: "255.255.255.255"))
            }
        }
        if preferences.doNotSetDNS {
            for server in Set(systemDNS) where !seen.contains(server) {
                if IPAddressFamily.ipv4.contains(server) {
                    v4Excluded.append(NEIPv4Route(destinationAddress: server, subnetMask: "255.255.255.255"))
                } else if IPAddressFamily.ipv6.contains(server) {
                    v6Excluded.append(NEIPv6Route(destinationAddress: server, networkPrefixLength: 128))
                }
            }
        }
        v4.excludedRoutes = v4Excluded
        settings.ipv4Settings = v4

        if preferences.addressFamily == .ipv6, !account.ipv6.isEmpty {
            let v6 = NEIPv6Settings(addresses: [account.ipv6], networkPrefixLengths: [128])
            v6.includedRoutes = preferences.doNotSetDNS
                ? [NEIPv6Route(destinationAddress: "::", networkPrefixLength: 1), NEIPv6Route(destinationAddress: "8000::", networkPrefixLength: 1)]
                : [NEIPv6Route.default()]
            if !v6Excluded.isEmpty { v6.excludedRoutes = v6Excluded }
            settings.ipv6Settings = v6
        }

        if !preferences.doNotSetDNS {
            let dns = NEDNSSettings(servers: activeDNSServers)
            dns.matchDomains = [""]
            dns.matchDomainsNoSearch = true
            settings.dnsSettings = dns
        }
        return settings
    }

    static func parseSystemDNS(_ lines: String) -> [String] {
        lines.split(whereSeparator: { $0.isWhitespace }).compactMap { item in
            let text = String(item)
            if IPAddressFamily.allCases.contains(where: { $0.contains(text) }) { return text }
            return WARPEndpoint.parse(text, kind: .wg)?.host
        }
    }
}

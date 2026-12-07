import Foundation
import NetworkExtension

enum TunnelNetworkSettings {
    static func make(endpoint: WARPEndpoint, mtu: Int, dnsAddress: String, preferences: UserSettings = UserSettings(),
        systemDNS: [String] = [], additionalEndpoints: [WARPEndpoint] = []) throws -> NEPacketTunnelNetworkSettings {
        guard endpoint.isValid, additionalEndpoints.allSatisfy(\.isValid) else { throw WARPError.message("无效的隧道端点。") }
        let transport = endpoint.transportEndpoint
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: transport.host)
        settings.mtu = NSNumber(value: mtu)
        let v4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.252"])
        // Two half-routes cover the Internet without making this interface the DNS default.
        // iOS otherwise reports an unsatisfied path when a default tunnel has no DNS settings.
        v4.includedRoutes = preferences.doNotSetDNS
            ? [NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "128.0.0.0"), NEIPv4Route(destinationAddress: "128.0.0.0", subnetMask: "128.0.0.0")]
            : [NEIPv4Route.default()]
        let v6 = NEIPv6Settings(addresses: ["fdfe:dcba:9876::1"], networkPrefixLengths: [126])
        v6.includedRoutes = preferences.doNotSetDNS
            ? [NEIPv6Route(destinationAddress: "::", networkPrefixLength: 1), NEIPv6Route(destinationAddress: "8000::", networkPrefixLength: 1)]
            : [NEIPv6Route.default()]
        // Binding a socket to the physical interface alone does not avoid iOS route recursion.
        // Exclude only the outer server, using the correct address family and host prefix.
        var seen = Set<String>()
        for server in ([endpoint] + additionalEndpoints).map(\.transportEndpoint) where seen.insert(server.host).inserted {
            if server.family == .ipv6 {
                var routes = v6.excludedRoutes ?? []
                routes.append(NEIPv6Route(destinationAddress: server.host, networkPrefixLength: 128)); v6.excludedRoutes = routes
            } else {
                var routes = v4.excludedRoutes ?? []
                routes.append(NEIPv4Route(destinationAddress: server.host, subnetMask: "255.255.255.255")); v4.excludedRoutes = routes
            }
        }
        if preferences.doNotSetDNS {
            for server in Set(systemDNS) where !seen.contains(server) {
                if IPAddressFamily.ipv4.contains(server) {
                    var routes = v4.excludedRoutes ?? []
                    routes.append(NEIPv4Route(destinationAddress: server, subnetMask: "255.255.255.255")); v4.excludedRoutes = routes
                } else if IPAddressFamily.ipv6.contains(server) {
                    var routes = v6.excludedRoutes ?? []
                    routes.append(NEIPv6Route(destinationAddress: server, networkPrefixLength: 128)); v6.excludedRoutes = routes
                }
            }
        }
        settings.ipv4Settings = v4
        settings.ipv6Settings = v6
        if !preferences.doNotSetDNS {
            let dns = NEDNSSettings(servers: [dnsAddress])
            dns.matchDomains = [""]
            dns.matchDomainsNoSearch = true
            settings.dnsSettings = dns
        }
        return settings
    }

    /// Builds NEPacketTunnelNetworkSettings for Native L3 (Rust BoringTun) mode.
    /// Uses Cloudflare WARP's real assigned interface IPv4/IPv6 and kernel-level excludedRoutes for split routing.
    static func makeNativeL3(endpoint: WARPEndpoint, account: WARPAccount, mtu: Int, preferences: UserSettings = UserSettings(),
        systemDNS: [String] = [], additionalEndpoints: [WARPEndpoint] = []) throws -> NEPacketTunnelNetworkSettings {
        guard endpoint.isValid, additionalEndpoints.allSatisfy(\.isValid) else { throw WARPError.message("无效的隧道端点。") }
        guard !account.ipv4.isEmpty else { throw WARPError.message("WARP 账号缺少有效的 IPv4 隧道地址。") }
        let transport = endpoint.transportEndpoint
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: transport.host)
        settings.mtu = NSNumber(value: mtu)

        let v4 = NEIPv4Settings(addresses: [account.ipv4], subnetMasks: ["255.255.255.255"])
        let compiledSplit = preferences.routing.mode == .split ? SplitRuleStore.shared.loadCompiled() : nil
        let effectiveFinal = compiledSplit?.finalAction ?? .proxy

        let customIPsForRoutes = ((try? preferences.dnsServers()) ?? []).compactMap { entry -> String? in
            guard let url = URLComponents(string: entry), let host = url.host else { return nil }
            let clean = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            return IPAddressFamily.allCases.contains(where: { $0.contains(clean) }) ? clean : nil
        }
        let activeDNSServers = customIPsForRoutes.isEmpty
            ? (preferences.addressFamily == .ipv6 ? ["2606:4700:4700::1111", "1.1.1.1"] : ["1.1.1.1", "1.0.0.1"])
            : customIPsForRoutes

        var v4Excluded: [NEIPv4Route] = CNExcludedRoutes.lanRoutes()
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
                if let compiledSplit {
                    v4Excluded.append(contentsOf: compiledSplit.directIPv4.map(\.neIPv4Route))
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
            let customIPs = ((try? preferences.dnsServers()) ?? []).compactMap { entry -> String? in
                guard let url = URLComponents(string: entry), let host = url.host else { return nil }
                let clean = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
                return IPAddressFamily.allCases.contains(where: { $0.contains(clean) }) ? clean : nil
            }
            let servers = customIPs.isEmpty
                ? (preferences.addressFamily == .ipv6 ? ["2606:4700:4700::1111", "1.1.1.1"] : ["1.1.1.1", "1.0.0.1"])
                : customIPs
            let dns = NEDNSSettings(servers: servers)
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

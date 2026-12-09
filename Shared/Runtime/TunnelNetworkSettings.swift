import Foundation
import NetworkExtension

/// One immutable policy per provider generation. A split policy can never silently become global.
enum ProviderRoutingPolicy {
    case global
    case split(SplitRuleIndex)

    var revision: String? {
        if case .split(let index) = self { return index.revision }
        return nil
    }

    static func load(mode: RoutingMode, using loader: () throws -> SplitRuleIndex = { try SplitRuleStore.shared.loadIndex() }) throws -> Self {
        switch mode {
        case .global: return .global
        case .split: return .split(try loader())
        }
    }

    func validate(requestedRevision: String?) throws {
        guard revision == requestedRevision else { throw WARPError.message("规则版本已变化，请重新应用。") }
    }
}

enum TunnelNetworkSettings {
    static let routeBudget = 350

    static func makeNativeL3(endpoint: WARPEndpoint, account: WARPAccount, mtu: Int, preferences: UserSettings,
        policy: ProviderRoutingPolicy, systemDNS: [String] = [], additionalEndpoints: [WARPEndpoint] = [],
        dynamicDirectIPv4s: [IPv4CIDR] = []) throws -> NEPacketTunnelNetworkSettings {
        guard endpoint.isValid, additionalEndpoints.allSatisfy(\.isValid) else { throw WARPError.message("无效的隧道端点。") }
        guard IPAddressFamily.ipv4.contains(account.ipv4) else { throw WARPError.message("WARP 账号缺少有效的 IPv4 隧道地址。") }
        guard (policy.revision != nil) == (preferences.routing.mode == .split) else { throw WARPError.message("路由索引与模式不匹配。") }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: endpoint.transportEndpoint.host)
        settings.mtu = NSNumber(value: mtu)
        let v4 = NEIPv4Settings(addresses: [account.ipv4], subnetMasks: ["255.255.255.255"])
        let customIPs = ((try? preferences.dnsServers()) ?? []).compactMap { entry -> String? in
            guard let raw = URLComponents(string: entry)?.host else { return nil }
            let host = raw.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            return IPAddressFamily.allCases.contains { $0.contains(host) } ? host : nil
        }
        let dnsServers = customIPs.isEmpty
            ? (preferences.addressFamily == .ipv6 ? ["2606:4700:4700::1111", "1.1.1.1"] : ["1.1.1.1", "1.0.0.1"]) : customIPs
        let dnsHosts = preferences.doNotSetDNS ? systemDNS : dnsServers
        let dnsV4 = dnsHosts.compactMap { IPv4CIDR(cidrString: $0) }
        var v6Includes: [NEIPv6Route] = [NEIPv6Route.default()]
        var v6Excludes: [NEIPv6Route] = []
        v4.includedRoutes = [NEIPv4Route.default()]
        switch policy {
        case .global:
            // Global keeps the existing LAN and system-DNS exceptions.
            if preferences.doNotSetDNS {
                v4.includedRoutes = [NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "128.0.0.0"),
                                     NEIPv4Route(destinationAddress: "128.0.0.0", subnetMask: "128.0.0.0")]
                v6Includes = [NEIPv6Route(destinationAddress: "::", networkPrefixLength: 1),
                              NEIPv6Route(destinationAddress: "8000::", networkPrefixLength: 1)]
            }
            var exclusions = CNExcludedRoutes.lanRoutes()
            let hosts = ([endpoint] + additionalEndpoints).map { $0.transportEndpoint.host }
                + (preferences.doNotSetDNS ? systemDNS : []) + ["223.5.5.5", "119.29.29.29"]
            for host in Set(hosts) {
                if let cidr = IPv4CIDR(cidrString: host) { exclusions.append(cidr.neIPv4Route) }
                else if IPAddressFamily.ipv6.contains(host) { v6Excludes.append(NEIPv6Route(destinationAddress: host, networkPrefixLength: 128)) }
            }
            v4.excludedRoutes = exclusions
        case .split(let index):
            // Provider-created outer UDP sockets are outside packetFlow. A system-wide /32 for
            // their peer would exempt *application* traffic to that IP as well. No such exception.
            if index.finalAction == .direct {
                guard !index.hasProtectedDomainRules, !preferences.doNotSetDNS || !systemDNS.isEmpty else {
                    throw WARPError.message("直连兜底无法安全表达域名保护规则或未知系统 DNS。")
                }
                var routes = Set(dnsV4)
                for action in [RuleAction.reject, .proxy] {
                    routes.formUnion(try index.cidrs(for: action, limit: routeBudget))
                }
                v6Includes = dnsHosts.filter { IPAddressFamily.ipv6.contains($0) }.map { NEIPv6Route(destinationAddress: $0, networkPrefixLength: 128) }
                guard routes.count + v6Includes.count <= routeBudget else { throw WARPError.message("受保护路由超过系统预算，已拒绝应用。") }
                v4.includedRoutes = routes.sorted { ($0.network, $0.prefix) < ($1.network, $1.prefix) }.map(\.neIPv4Route)
            } else if index.finalAction == .proxy, !preferences.doNotSetDNS || !systemDNS.isEmpty {
                // Static CN aggregates + stable learned domestic /32s bypass the tunnel at kernel
                // level. The full rule index remains in the data plane. Do not gate this on
                // `hasProtectedDomainRules`: explicit IP-CIDR DIRECT rules are authoritative and
                // the previous all-or-nothing gate sent every domestic flow through WARP.
                // Budget: 7 LAN + 100 CN aggregates + <=235 dynamic + 2 DNS = <=344 <= 350.
                var candidates = CNExcludedRoutes.lanRoutes() + CNExcludedRoutes.cnRoutes(limit: 100)
                candidates.append(contentsOf: dynamicDirectIPv4s.map(\.neIPv4Route))
                var seen = Set<String>()
                candidates = candidates.filter { route in
                    let key = "\(route.destinationAddress)/\(route.destinationSubnetMask)"
                    return seen.insert(key).inserted
                }
                if candidates.count > routeBudget { candidates = Array(candidates.prefix(routeBudget)) }
                v4.excludedRoutes = candidates.filter { route in
                    guard let cidr = Self.cidr(from: route) else { return false }
                    return cidr.prefix > 0 && !dnsV4.contains { cidr.overlaps($0) }
                }
            }
        }
        settings.ipv4Settings = v4
        if preferences.addressFamily == .ipv6 || preferences.routing.mode == .split {
            guard IPAddressFamily.ipv6.contains(account.ipv6) else { throw WARPError.message("无法安全设置 IPv6 路由，账号缺少 IPv6 隧道地址。") }
            let v6 = NEIPv6Settings(addresses: [account.ipv6], networkPrefixLengths: [128])
            v6.includedRoutes = v6Includes
            v6.excludedRoutes = v6Excludes
            settings.ipv6Settings = v6
        }
        if !preferences.doNotSetDNS {
            let dns = NEDNSSettings(servers: dnsServers)
            dns.matchDomains = [""]; dns.matchDomainsNoSearch = true
            settings.dnsSettings = dns
        }
        return settings
    }

    // Legacy Clash TUN callers supply the in-tunnel DNS listener rather than a WARP account.
    // Clash evaluates policy in userspace; unlike Native L3 it uses synthetic interface addresses.
    static func make(endpoint: WARPEndpoint, mtu: Int, dnsAddress: String, preferences: UserSettings = UserSettings(),
        systemDNS: [String] = [], additionalEndpoints: [WARPEndpoint] = []) throws -> NEPacketTunnelNetworkSettings {
        guard endpoint.isValid, additionalEndpoints.allSatisfy(\.isValid) else { throw WARPError.message("无效的隧道端点。") }
        let result = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: endpoint.transportEndpoint.host)
        result.mtu = NSNumber(value: mtu)
        let v4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.252"])
        let v6 = NEIPv6Settings(addresses: ["fdfe:dcba:9876::1"], networkPrefixLengths: [126])
        v4.includedRoutes = preferences.doNotSetDNS ? [NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "128.0.0.0"), NEIPv4Route(destinationAddress: "128.0.0.0", subnetMask: "128.0.0.0")] : [.default()]
        v6.includedRoutes = preferences.doNotSetDNS ? [NEIPv6Route(destinationAddress: "::", networkPrefixLength: 1), NEIPv6Route(destinationAddress: "8000::", networkPrefixLength: 1)] : [.default()]
        let hosts = ([endpoint] + additionalEndpoints).map { $0.transportEndpoint.host } + (preferences.doNotSetDNS ? systemDNS : [])
        var seen = Set<String>()
        let unique = hosts.filter { seen.insert($0).inserted }
        v4.excludedRoutes = unique.filter { IPAddressFamily.ipv4.contains($0) }.map { NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255") }
        v6.excludedRoutes = unique.filter { IPAddressFamily.ipv6.contains($0) }.map { NEIPv6Route(destinationAddress: $0, networkPrefixLength: 128) }
        result.ipv4Settings = v4; result.ipv6Settings = v6
        if !preferences.doNotSetDNS {
            let dns = NEDNSSettings(servers: [dnsAddress]); dns.matchDomains = [""]; dns.matchDomainsNoSearch = true
            result.dnsSettings = dns
        }
        return result
    }

    private static func cidr(from route: NEIPv4Route) -> IPv4CIDR? {
        let octets = route.destinationSubnetMask.split(separator: ".").compactMap { UInt8(String($0)) }
        guard octets.count == 4 else { return nil }
        let mask = octets.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        let prefix = mask.nonzeroBitCount
        guard prefix <= 32,
              mask == (prefix == 0 ? 0 : (~UInt32(0) << (32 - UInt32(prefix)))) else { return nil }
        return IPv4CIDR(cidrString: route.destinationAddress + "/" + String(prefix))
    }

    static func parseSystemDNS(_ lines: String) -> [String] {
        lines.split(whereSeparator: { $0.isWhitespace }).compactMap { item in
            let text = String(item)
            if IPAddressFamily.allCases.contains(where: { $0.contains(text) }) { return text }
            return WARPEndpoint.parse(text, kind: .wg)?.host
        }
    }
}

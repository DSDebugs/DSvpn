import Darwin
import Foundation
import NetworkExtension
import os

/// One immutable policy per provider generation. A split policy can never silently become global.
enum ProviderRoutingPolicy {
    case global
    case split(SplitRuleIndex)

    var revision: String? {
        if case .split(let index) = self { return index.revision }
        return nil
    }

    static func load(mode: RoutingMode, verifyDigest: Bool = true, using loader: (() throws -> SplitRuleIndex)? = nil) throws -> Self {
        switch mode {
        case .global: return .global
        case .split:
            if let loader {
                return .split(try loader())
            }
            return .split(try SplitRuleStore.shared.loadIndex(verifyDigest: verifyDigest))
        }
    }

    func validate(requestedRevision: String?) throws {
        guard revision == requestedRevision else { throw WARPError.message("规则版本已变化，请重新应用。") }
    }
}

enum RouteCaptureMode: Equatable, Sendable {
    case global
    case kernelBypass(included: Int, budget: Int, truncatedReject: Int)
    case fullCapture(reason: String)

    var summary: String {
        switch self {
        case .global:
            return "global"
        case .kernelBypass(let included, let budget, let truncatedReject):
            if truncatedReject > 0 {
                return "kernel-bypass(included=\(included)/\(budget), truncatedReject=\(truncatedReject))"
            }
            return "kernel-bypass(included=\(included)/\(budget))"
        case .fullCapture(let reason):
            return "full-capture(reason=\(reason))"
        }
    }
}

struct TunnelRoutePlan: @unchecked Sendable {
    let settings: NEPacketTunnelNetworkSettings
    let mode: RouteCaptureMode
    let includedCount: Int
    let excludedCount: Int
}

enum TunnelNetworkSettings {
    static let routeBudget = 350
    static let includedRouteBudget = 1500
    static let excludedRouteBudget = 350

    static func makeNativeL3(endpoint: WARPEndpoint, account: WARPAccount, mtu: Int, preferences: UserSettings,
        policy: ProviderRoutingPolicy, systemDNS: [String] = [], additionalEndpoints: [WARPEndpoint] = [],
        dynamicDirectIPv4s: [IPv4CIDR] = [], useL4FakeIP: Bool = false) throws -> NEPacketTunnelNetworkSettings {
        try makeNativeL3Plan(
            endpoint: endpoint, account: account, mtu: mtu, preferences: preferences,
            policy: policy, systemDNS: systemDNS, additionalEndpoints: additionalEndpoints,
            dynamicDirectIPv4s: dynamicDirectIPv4s, useL4FakeIP: useL4FakeIP
        ).settings
    }

    static func makeNativeL3Plan(endpoint: WARPEndpoint, account: WARPAccount, mtu: Int, preferences: UserSettings,
        policy: ProviderRoutingPolicy, systemDNS: [String] = [], additionalEndpoints: [WARPEndpoint] = [],
        dynamicDirectIPv4s: [IPv4CIDR] = [], useL4FakeIP: Bool = false) throws -> TunnelRoutePlan {
        guard endpoint.isValid, additionalEndpoints.allSatisfy(\.isValid) else { throw WARPError.message("无效的隧道端点。") }
        guard IPAddressFamily.ipv4.contains(account.ipv4) else { throw WARPError.message("WARP 账号缺少有效的 IPv4 隧道地址。") }
        return try buildNativeL3Plan(
            tunnelRemoteAddress: endpoint.transportEndpoint.host,
            localIPv4: account.ipv4,
            localIPv6: account.ipv6,
            endpointHosts: ([endpoint] + additionalEndpoints).map { $0.transportEndpoint.host },
            mtu: mtu,
            preferences: preferences,
            policy: policy,
            systemDNS: systemDNS,
            dynamicDirectIPv4s: dynamicDirectIPv4s,
            useL4FakeIP: useL4FakeIP
        )
    }

    static func resolveServerIPs(_ host: String) -> [String] {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        if IPv4CIDR(cidrString: trimmed) != nil || IPAddressFamily.ipv6.contains(trimmed) {
            return [trimmed]
        }
        var hints = addrinfo(
            ai_flags: 0,
            ai_family: AF_UNSPEC,
            ai_socktype: SOCK_STREAM,
            ai_protocol: IPPROTO_TCP,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil
        )
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(trimmed, nil, &hints, &res) == 0, let first = res else {
            return []
        }
        defer { freeaddrinfo(res) }
        var ips: [String] = []
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let info = cur {
            if let sa = info.pointee.ai_addr {
                var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(sa, info.pointee.ai_addrlen, &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let ip = String(cString: hostBuf)
                    if !ip.isEmpty && !ips.contains(ip) {
                        ips.append(ip)
                    }
                }
            }
            cur = info.pointee.ai_next
        }
        return ips
    }

    static func makeAnyTLSNativeL3Plan(node: AnyTLSNode, mtu: Int, preferences: UserSettings,
        policy: ProviderRoutingPolicy, systemDNS: [String] = [],
        resolvedServerIPs: [String] = [],
        dynamicDirectIPv4s: [IPv4CIDR] = [], useL4FakeIP: Bool = false) throws -> TunnelRoutePlan {
        let host = node.server.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, (1...65535).contains(node.port) else {
            throw WARPError.message("无效的 GLaDOS AnyTLS 节点地址或端口。")
        }
        let extraIPs = resolvedServerIPs.isEmpty ? resolveServerIPs(host) : resolvedServerIPs
        let hosts = Array(Set([host] + extraIPs))
        return try buildNativeL3Plan(
            tunnelRemoteAddress: host,
            localIPv4: "172.16.0.2",
            localIPv6: "fd00::2",
            endpointHosts: hosts,
            mtu: mtu,
            preferences: preferences,
            policy: policy,
            systemDNS: systemDNS,
            dynamicDirectIPv4s: dynamicDirectIPv4s,
            useL4FakeIP: useL4FakeIP
        )
    }

    private static func buildNativeL3Plan(tunnelRemoteAddress: String, localIPv4: String, localIPv6: String,
        endpointHosts: [String], mtu: Int, preferences: UserSettings,
        policy: ProviderRoutingPolicy, systemDNS: [String] = [],
        dynamicDirectIPv4s: [IPv4CIDR] = [], useL4FakeIP: Bool = false) throws -> TunnelRoutePlan {
        guard (policy.revision != nil) == (preferences.routing.mode == .split) else { throw WARPError.message("路由索引与模式不匹配。") }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: tunnelRemoteAddress)
        settings.mtu = NSNumber(value: mtu)
        let v4 = NEIPv4Settings(addresses: [localIPv4], subnetMasks: ["255.255.255.255"])
        let customIPs = preferences.customDNSIPs()
        let defaultProtectedServers = preferences.addressFamily == .ipv6
            ? UserSettings.defaultProxyDoHBootstrapIPv6 : UserSettings.defaultProxyDoHBootstrapIPs
        let defaultPlainServers = preferences.addressFamily == .ipv6
            ? ["2606:4700:4700::1111", "1.1.1.1"] : ["1.1.1.1", "1.0.0.1"]
        let dnsServers = customIPs.isEmpty
            ? (preferences.privacyMode != .off ? defaultProtectedServers : defaultPlainServers)
            : customIPs
        // Split routing relies on FakeIP virtual DNS; ignore doNotSetDNS when split mode is active.
        let isGlobalPolicy: Bool
        if case .global = policy { isGlobalPolicy = true } else { isGlobalPolicy = false }
        let effectiveDoNotSetDNS = (isGlobalPolicy || !useL4FakeIP) ? preferences.doNotSetDNS : false
        let dnsHosts = effectiveDoNotSetDNS ? systemDNS : dnsServers
        let dnsV4 = dnsHosts.compactMap { IPv4CIDR(cidrString: $0) }
        var v6Includes: [NEIPv6Route] = [NEIPv6Route.default()]
        var v6Excludes: [NEIPv6Route] = []
        v4.includedRoutes = [NEIPv4Route.default()]
        var routeMode: RouteCaptureMode = .global
        switch policy {
        case .global:
            // Global keeps LAN exceptions unless strict Kill Switch is enabled, and never leaks
            // domestic DNS resolvers (223.5.5.5 / 119.29.29.29) when privacy protection is active.
            if effectiveDoNotSetDNS {
                v4.includedRoutes = [NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "128.0.0.0"),
                                     NEIPv4Route(destinationAddress: "128.0.0.0", subnetMask: "128.0.0.0")]
                v6Includes = [NEIPv6Route(destinationAddress: "::", networkPrefixLength: 1),
                              NEIPv6Route(destinationAddress: "8000::", networkPrefixLength: 1)]
            }
            var exclusions = preferences.privacyMode == .strict ? [NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0")] : CNExcludedRoutes.lanRoutes()
            var hosts = endpointHosts
                + (effectiveDoNotSetDNS ? systemDNS : [])
            if preferences.privacyMode == .off {
                hosts.append(contentsOf: ["223.5.5.5", "119.29.29.29"])
            }
            for host in Set(hosts) {
                if let cidr = IPv4CIDR(cidrString: host) { exclusions.append(cidr.neIPv4Route) }
                else if IPAddressFamily.ipv6.contains(host) { v6Excludes.append(NEIPv6Route(destinationAddress: host, networkPrefixLength: 128)) }
            }
            v4.excludedRoutes = exclusions
        case .split(let index):
            if useL4FakeIP {
                let endpointExclusions: [NEIPv4Route] = Set(endpointHosts).compactMap { host in
                    if let cidr = IPv4CIDR(cidrString: host) { return cidr.neIPv4Route }
                    if IPAddressFamily.ipv6.contains(host) { v6Excludes.append(NEIPv6Route(destinationAddress: host, networkPrefixLength: 128)) }
                    return nil
                }
                // Kernel-bypass whitelist fast path: when finalAction == .direct, capture ONLY
                // P0 (FakeIP + DNS), P1 (.proxy CIDRs), and P2 (.reject CIDRs up to remaining budget)
                // so domestic traffic flows natively through iOS Wi-Fi/5G without touching utun.
                var appliedKernelBypass = false
                if index.finalAction == .direct, !effectiveDoNotSetDNS {
                    let fakeIPv4PoolCIDR = IPv4CIDR(network: 0xC612_0000, prefix: 15) // 198.18.0.0/15
                    var p0CIDRs = Set<IPv4CIDR>([fakeIPv4PoolCIDR])
                    p0CIDRs.formUnion(dnsV4)
                    var v6BypassIncludes = dnsHosts.filter { IPAddressFamily.ipv6.contains($0) }.map {
                        NEIPv6Route(destinationAddress: $0, networkPrefixLength: 128)
                    }
                    if preferences.addressFamily == .ipv6 {
                        v6BypassIncludes.append(NEIPv6Route(destinationAddress: "fd00:198:18::", networkPrefixLength: 48))
                    }
                    let remainingAfterP0 = includedRouteBudget - p0CIDRs.count - v6BypassIncludes.count
                    let proxySlice = index.cidrs(for: .proxy, maxCount: max(0, remainingAfterP0))
                    var includeCIDRs = p0CIDRs
                    includeCIDRs.formUnion(proxySlice.cidrs)
                    if proxySlice.truncated == 0 && (includeCIDRs.count + v6BypassIncludes.count <= includedRouteBudget) {
                        let remainingForReject = max(0, includedRouteBudget - includeCIDRs.count - v6BypassIncludes.count)
                        let rejectSlice = index.cidrs(for: .reject, maxCount: remainingForReject)
                        includeCIDRs.formUnion(rejectSlice.cidrs)
                        while includeCIDRs.count + v6BypassIncludes.count > includedRouteBudget,
                              let extra = rejectSlice.cidrs.last(where: { !p0CIDRs.contains($0) && !proxySlice.cidrs.contains($0) && includeCIDRs.contains($0) }) {
                            includeCIDRs.remove(extra)
                        }
                        v4.includedRoutes = includeCIDRs.sorted { ($0.network, $0.prefix) < ($1.network, $1.prefix) }.map(\.neIPv4Route)
                        let directDNSExclusions: [NEIPv4Route] = Array(["223.5.5.5", "119.29.29.29", "223.6.6.6", "119.28.28.28"].compactMap { ip -> NEIPv4Route? in
                            guard let cidr = IPv4CIDR(cidrString: ip), !dnsV4.contains(where: { cidr.overlaps($0) }) else { return nil }
                            return cidr.neIPv4Route
                        }.prefix(2))
                        v4.excludedRoutes = directDNSExclusions + endpointExclusions
                        v6Includes = v6BypassIncludes
                        routeMode = .kernelBypass(
                            included: includeCIDRs.count + v6BypassIncludes.count,
                            budget: includedRouteBudget,
                            truncatedReject: rejectSlice.truncated
                        )
                        appliedKernelBypass = true
                    } else {
                        routeMode = .fullCapture(reason: "proxy-cidr-overflow")
                        Logger(subsystem: AppIdentity.diagnosticsSubsystem, category: "TunnelNetworkSettings")
                            .warning("Split proxy CIDRs exceeded includedRouteBudget (\(includedRouteBudget)); falling back to full-capture FakeIP mode.")
                    }
                } else {
                    routeMode = .fullCapture(reason: effectiveDoNotSetDNS ? "do-not-set-dns" : "final-\(index.finalAction.rawValue)")
                }
                if !appliedKernelBypass {
                    // Full-capture FakeIP mode (for finalAction == .proxy/.reject or strict Kill Switch).
                    if effectiveDoNotSetDNS {
                        v4.includedRoutes = [NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "128.0.0.0"),
                                             NEIPv4Route(destinationAddress: "128.0.0.0", subnetMask: "128.0.0.0")]
                        v6Includes = [NEIPv6Route(destinationAddress: "::", networkPrefixLength: 1),
                                      NEIPv6Route(destinationAddress: "8000::", networkPrefixLength: 1)]
                    }
                    var exclusions = preferences.privacyMode == .strict ? [NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0")] : CNExcludedRoutes.lanRoutes()
                    if preferences.privacyMode != .strict {
                        let directDNSExclusions: [NEIPv4Route] = Array(["223.5.5.5", "119.29.29.29", "223.6.6.6", "119.28.28.28"].compactMap { ip -> NEIPv4Route? in
                            guard let cidr = IPv4CIDR(cidrString: ip), !dnsV4.contains(where: { cidr.overlaps($0) }) else { return nil }
                            return cidr.neIPv4Route
                        }.prefix(2))
                        exclusions.append(contentsOf: directDNSExclusions)
                        if index.finalAction == .proxy {
                            let cnAndDynamic = CNExcludedRoutes.cnRoutes(limit: 200) + dynamicDirectIPv4s.map(\.neIPv4Route)
                            let safeBypass = cnAndDynamic.filter { route in
                                guard let cidr = Self.cidr(from: route), cidr.prefix > 0 else { return false }
                                return !dnsV4.contains(where: { cidr.overlaps($0) })
                                    && !index.overlaps(cidr, action: .proxy)
                                    && !index.overlaps(cidr, action: .reject)
                            }
                            exclusions.append(contentsOf: safeBypass)
                        }
                    }
                    exclusions.append(contentsOf: endpointExclusions)
                    var seen = Set<String>()
                    let deduped = exclusions.filter { route in
                        let key = "\(route.destinationAddress)/\(route.destinationSubnetMask)"
                        return seen.insert(key).inserted
                    }
                    if deduped.count > excludedRouteBudget {
                        let mandatoryKeys = Set(endpointExclusions.map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" })
                        let mandatory = deduped.filter { mandatoryKeys.contains("\($0.destinationAddress)/\($0.destinationSubnetMask)") }
                        let optional = deduped.filter { !mandatoryKeys.contains("\($0.destinationAddress)/\($0.destinationSubnetMask)") }
                        let keepOptional = max(0, excludedRouteBudget - mandatory.count)
                        v4.excludedRoutes = Array(optional.prefix(keepOptional)) + mandatory
                    } else {
                        v4.excludedRoutes = deduped
                    }
                }
            } else if index.finalAction == .direct {
                guard !index.hasProtectedDomainRules, !effectiveDoNotSetDNS || !systemDNS.isEmpty else {
                    throw WARPError.message("直连兜底无法安全表达域名保护规则或未知系统 DNS。")
                }
                var routes: Set<IPv4CIDR> = Set(dnsV4)
                for action in [RuleAction.reject, .proxy] {
                    routes.formUnion(try index.cidrs(for: action, limit: routeBudget))
                }
                v6Includes = dnsHosts.filter { IPAddressFamily.ipv6.contains($0) }.map { NEIPv6Route(destinationAddress: $0, networkPrefixLength: 128) }
                guard routes.count + v6Includes.count <= routeBudget else { throw WARPError.message("受保护路由超过系统预算，已拒绝应用。") }
                v4.includedRoutes = routes.sorted { ($0.network, $0.prefix) < ($1.network, $1.prefix) }.map { $0.neIPv4Route }
            } else if index.finalAction == .proxy, !effectiveDoNotSetDNS || !systemDNS.isEmpty {
                // Static CN aggregates + stable learned domestic /32s bypass the tunnel at kernel
                // level. The full rule index remains in the data plane.
                // Budget: 7 LAN + 100 CN aggregates + <=235 dynamic + 2 DNS = <=344 <= 350.
                var candidates = CNExcludedRoutes.lanRoutes() + CNExcludedRoutes.cnRoutes(limit: 100)
                for host in Set(endpointHosts) {
                    if let cidr = IPv4CIDR(cidrString: host) { candidates.append(cidr.neIPv4Route) }
                    else if IPAddressFamily.ipv6.contains(host) { v6Excludes.append(NEIPv6Route(destinationAddress: host, networkPrefixLength: 128)) }
                }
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
            guard IPAddressFamily.ipv6.contains(localIPv6) else { throw WARPError.message("无法安全设置 IPv6 路由，账号缺少 IPv6 隧道地址。") }
            let v6 = NEIPv6Settings(addresses: [localIPv6], networkPrefixLengths: [128])
            v6.includedRoutes = v6Includes
            v6.excludedRoutes = v6Excludes
            settings.ipv6Settings = v6
        } else if preferences.routing.mode == .global {
            // Capture IPv6 in Global+IPv4 mode so dual-stack traffic cannot bypass the tunnel.
            let v6Addr = IPAddressFamily.ipv6.contains(localIPv6) ? localIPv6 : "fd00::1"
            let v6 = NEIPv6Settings(addresses: [v6Addr], networkPrefixLengths: [128])
            v6.includedRoutes = v6Includes
            v6.excludedRoutes = v6Excludes
            settings.ipv6Settings = v6
        }
        if !effectiveDoNotSetDNS {
            settings.dnsSettings = makeDNSSettings(preferences: preferences, policy: policy, fallbackServers: dnsServers)
        }
        return TunnelRoutePlan(
            settings: settings,
            mode: routeMode,
            includedCount: v4.includedRoutes?.count ?? 0,
            excludedCount: v4.excludedRoutes?.count ?? 0
        )
    }

    private static func makeDNSSettings(
        preferences: UserSettings,
        policy: ProviderRoutingPolicy,
        fallbackServers: [String]
    ) -> NEDNSSettings {
        // In Global mode with privacy protection active, configure native iOS encrypted DNS
        // (DoH / DoT). mDNSResponder sends this TLS 1.3 stream through utun -> WireGuard,
        // preventing both the local ISP and Cloudflare WARP from observing plaintext DNS.
        if case .global = policy, preferences.privacyMode != .off {
            if let customDoH = preferences.preferredProxyDoHURL() {
                let doh = NEDNSOverHTTPSSettings(servers: preferences.customDNSIPs().isEmpty ? fallbackServers : preferences.customDNSIPs())
                doh.serverURL = customDoH
                doh.matchDomains = [""]
                doh.matchDomainsNoSearch = true
                return doh
            }
            if let customDoT = preferences.preferredProxyDoTServerName() {
                let dot = NEDNSOverTLSSettings(servers: preferences.customDNSIPs().isEmpty ? fallbackServers : preferences.customDNSIPs())
                dot.serverName = customDoT
                dot.matchDomains = [""]
                dot.matchDomainsNoSearch = true
                return dot
            }
            if preferences.customDNSIPs().isEmpty, let defaultDoH = URL(string: UserSettings.defaultProxyDoHURL) {
                let doh = NEDNSOverHTTPSSettings(servers: fallbackServers)
                doh.serverURL = defaultDoH
                doh.matchDomains = [""]
                doh.matchDomainsNoSearch = true
                return doh
            }
        }
        let dns = NEDNSSettings(servers: fallbackServers)
        dns.matchDomains = [""]
        dns.matchDomainsNoSearch = true
        return dns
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

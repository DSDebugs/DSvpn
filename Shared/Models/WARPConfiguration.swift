import Foundation
import Network

enum WARPProtocol: String, CaseIterable, Codable, Identifiable, Sendable {
    case awg, wg, masque, wwarp
    static let singleHopCases = allCases.filter { $0 != .wwarp }
    var id: String { rawValue }
    var label: String { self == .wwarp ? "WARP-in-WARP" : rawValue.uppercased() }
    func storageKey(layers: WARPLayers?) -> String {
        self == .wwarp ? "\(rawValue)-\((layers ?? WARPLayers()).id)" : rawValue
    }
    var detail: String {
        switch self {
        case .wg: return "WireGuard"
        case .awg: return "AmneziaWG"
        case .masque: return "MASQUE · HTTP/3"
        case .wwarp: return label
        }
    }
}

enum WARPLayerProtocol: String, CaseIterable, Codable, Identifiable, Sendable {
    case wg, awg
    var id: String { rawValue }
    var kind: WARPProtocol { self == .wg ? .wg : .awg }
}

struct WARPLayers: Codable, Equatable, Sendable {
    var inner: WARPLayerProtocol = .wg
    var outer: WARPLayerProtocol = .wg
    var id: String { "\(outer.rawValue)-\(inner.rawValue)" }
}

struct WARPRoute: Codable, Equatable, Sendable {
    let layers: WARPLayers
    let outerHost: String
    let outerPort: Int

    var outerEndpoint: WARPEndpoint { WARPEndpoint(host: outerHost, port: outerPort, kind: layers.outer.kind) }
    var outboundName: String { "WARP Outer \(layers.outer.kind.label) \(outerEndpoint.address)" }
}

struct WARPEndpoint: Identifiable, Codable, Equatable, Sendable {
    let host: String
    let port: Int
    var kind: WARPProtocol = .wg
    let route: WARPRoute?
    var address: String { host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)" }
    var id: String {
        guard let route else { return "\(kind.rawValue):\(address)" }
        return "\(kind.rawValue)-\(route.layers.id):\(route.outerEndpoint.address)>\(address)"
    }
    var name: String {
        guard let route else { return "\(kind.label) \(address)" }
        return "\(route.layers.outer.kind.label) \(route.outerEndpoint.address) → \(route.layers.inner.kind.label) \(address)"
    }
    var transportEndpoint: WARPEndpoint { route?.outerEndpoint ?? self }
    var innerEndpoint: WARPEndpoint {
        guard let route else { return self }
        return Self(host: host, port: port, kind: route.layers.inner.kind)
    }
    var family: IPAddressFamily? { IPAddressFamily.allCases.first { $0.contains(host) } }
    var isValid: Bool {
        guard family != nil, (1...65535).contains(port) else { return false }
        if kind != .wwarp { return route == nil }
        return family == .ipv4 && route?.outerEndpoint.family == .ipv4 && route?.outerEndpoint.isValid == true
    }

    func matches(_ settings: UserSettings) -> Bool {
        isValid && kind == settings.tunnelProtocol && family == settings.addressFamily && route?.layers == settings.activeLayers
    }

    static func chained(inner: WARPEndpoint, outer: WARPEndpoint, layers: WARPLayers) -> Self {
        Self(host: inner.host, port: inner.port, kind: .wwarp, route: .init(layers: layers, outerHost: outer.host, outerPort: outer.port))
    }

    static func parse(_ address: String, kind: WARPProtocol) -> Self? {
        // IPv6 endpoints must be bracketed, otherwise the last hextet is ambiguous with a port.
        guard let parts = URLComponents(string: "udp://\(address)"), let rawHost = parts.host,
              let port = parts.port, parts.user == nil, parts.password == nil, parts.path.isEmpty,
              parts.query == nil, parts.fragment == nil else { return nil }
        let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let endpoint = Self(host: host, port: port, kind: kind)
        return endpoint.isValid ? endpoint : nil
    }

    private enum CodingKeys: String, CodingKey { case host, port, kind, route }
    init(host: String, port: Int, kind: WARPProtocol = .wg, route: WARPRoute? = nil) {
        self.host = host
        self.port = port
        self.kind = kind
        self.route = route
    }
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        host = try values.decode(String.self, forKey: .host)
        port = try values.decode(Int.self, forKey: .port)
        kind = try values.decodeIfPresent(WARPProtocol.self, forKey: .kind) ?? .wg
        route = try values.decodeIfPresent(WARPRoute.self, forKey: .route)
    }

    static func lookup(_ id: String) -> WARPEndpoint? {
        fixtures.first { $0.id == id } ?? fixtures.first { $0.kind == .wg && $0.address == id }
    }
    static func fixtures(for kind: WARPProtocol) -> [WARPEndpoint] { fixtures.filter { $0.kind == kind } }

    static func placeholder(for settings: UserSettings) -> Self {
        let fallback = WARPEndpoint(host: "8.39.125.159", port: 2408, kind: settings.tunnelProtocol == .wwarp ? .wg : settings.tunnelProtocol)
        guard let layers = settings.activeLayers else { return fixtures(for: settings.tunnelProtocol).first ?? fallback }
        let innerList = fixtures(for: layers.inner.kind)
        let outerList = fixtures(for: layers.outer.kind)
        let inner = innerList.dropFirst().first ?? innerList.first ?? WARPEndpoint(host: "8.6.112.85", port: 2408, kind: layers.inner.kind)
        let outer = outerList.first ?? WARPEndpoint(host: "8.39.125.159", port: 2408, kind: layers.outer.kind)
        return chained(inner: inner, outer: outer, layers: layers)
    }

    static func fromProviderConfiguration(_ values: [String: Any]) -> Self? {
        guard let host = values["host"] as? String, let port = values["port"] as? Int,
              let kind = WARPProtocol(rawValue: values["kind"] as? String ?? "wg") else { return nil }
        if kind == .wwarp {
            guard let data = values["endpoint"] as? Data, let endpoint = try? JSONDecoder().decode(Self.self, from: data),
                  endpoint.isValid, endpoint.kind == kind, endpoint.host == host, endpoint.port == port else { return nil }
            return endpoint
        }
        let endpoint = Self(host: host, port: port, kind: kind)
        return endpoint.isValid ? endpoint : nil
    }

    static let fixtures = [
        WARPEndpoint(host: "8.39.125.159", port: 2408),
        WARPEndpoint(host: "8.6.112.85", port: 2408),
        WARPEndpoint(host: "8.6.112.7", port: 500),
        WARPEndpoint(host: "8.6.112.26", port: 2408, kind: .awg),
        WARPEndpoint(host: "8.6.112.125", port: 2408, kind: .awg),
        WARPEndpoint(host: "8.6.112.93", port: 2408, kind: .awg),
        WARPEndpoint(host: "8.35.211.176", port: 2408, kind: .awg),
        WARPEndpoint(host: "162.159.198.2", port: 443, kind: .masque),
        WARPEndpoint(host: "162.159.198.1", port: 1701, kind: .masque),
        WARPEndpoint(host: "162.159.198.1", port: 8095, kind: .masque),
        WARPEndpoint(host: "162.159.198.2", port: 500, kind: .masque)
    ]
}

enum WARPConfiguration {
    static var group: String { AppIdentity.effectiveAppGroup }
    static var providerID: String { AppIdentity.effectiveProviderID }
    static let testURL = "https://cp.cloudflare.com/generate_204"
    #if DEBUG
    static let peerKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    static let masquePeerPEM = """
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG
    7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==
    -----END PUBLIC KEY-----
    """
    static let masqueIPv6 = "2606:4700:110:87dc:a080:e8a:7697:e741"
    #endif
    // IPv4, UDP and WireGuard overhead including worst-case padding, as in the Windows client.
    static let nestedOverhead = 60
    static let awgOptions: [String: Any] = [
        "jc": 6, "jmin": 10, "jmax": 50, "s1": 0, "s2": 0,
        "h1": 1, "h2": 2, "h3": 3, "h4": 4,
        "i1": "<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>"
    ]

    static func normalizePublicKey(_ pem: String) throws -> String {
        let encoded = pem.components(separatedBy: .newlines)
            .filter { !$0.hasPrefix("-----") }.joined().filter { !$0.isWhitespace }
        guard let data = Data(base64Encoded: encoded), !data.isEmpty else {
            throw WARPError.message("MASQUE 公钥格式错误。")
        }
        return data.base64EncodedString()
    }

    static func container() throws -> URL {
        guard let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
            throw WARPError.message("无法访问 VPN 共享容器，请检查 App Group 签名。")
        }
        return url
    }

    static func proxyDefinitions(endpoints: [WARPEndpoint], account: WARPAccount, family: IPAddressFamily, mtu: Int) throws -> [[String: Any]] {
        guard account.isRegistered, !endpoints.isEmpty, (1280...1500).contains(mtu),
              endpoints.allSatisfy({ $0.kind == account.kind && $0.isValid && $0.family == family }),
              family != .ipv6 || IPv6Address(account.ipv6) != nil else {
            throw WARPError.message("节点身份、地址族或 MTU 无效。")
        }
        if account.kind == .wwarp {
            guard family == .ipv4, let layers = endpoints.first?.route?.layers, let outer = account.outer?.identity,
                  endpoints.allSatisfy({ $0.route?.layers == layers }) else {
                throw WARPError.message("双层节点的内外层协议不匹配。")
            }
            var carriers = Set<String>()
            var proxies: [[String: Any]] = []
            for endpoint in endpoints {
                guard let route = endpoint.route else { continue }
                if carriers.insert(route.outboundName).inserted {
                    proxies.append(wireguardProxy(route.outerEndpoint, account: outer, name: route.outboundName, ipv6: false, mtu: mtu, keepalive: 0))
                }
                // Start each hop on demand so a cold inner tunnel does not preempt its carrier.
                var inner = wireguardProxy(endpoint.innerEndpoint, account: account, name: endpoint.name, ipv6: false,
                    mtu: mtu - nestedOverhead, keepalive: 0)
                inner["dialer-proxy"] = route.outboundName
                proxies.append(inner)
            }
            return proxies
        }
        let ipv6 = family == .ipv6
        return try endpoints.map { endpoint in
            guard endpoint.kind == .masque else {
                return wireguardProxy(endpoint, account: account, name: endpoint.name, ipv6: ipv6, mtu: mtu)
            }
            var proxy: [String: Any] = ["name": endpoint.name, "type": "masque", "server": endpoint.host, "port": endpoint.port,
                    "private-key": account.privateKey, "public-key": try normalizePublicKey(account.peerPublicKey),
                    "ip": "\(account.ipv4)/32",
                    "sni": "consumer-masque.cloudflareclient.com", "network": "quic",
                    "mtu": mtu, "udp": true, "skip-cert-verify": false,
                    "remote-dns-resolve": false]
            if !account.ipv6.isEmpty { proxy["ipv6"] = "\(account.ipv6)/128" }
            return proxy
        }
    }

    private static func wireguardProxy(_ endpoint: WARPEndpoint, account: WARPAccount, name: String, ipv6: Bool, mtu: Int,
        keepalive: Int = 25) -> [String: Any] {
        var proxy: [String: Any] = ["name": name, "type": "wireguard", "server": endpoint.host, "port": endpoint.port,
            "ip": account.ipv4, "private-key": account.privateKey, "public-key": account.peerPublicKey,
            "allowed-ips": ipv6 ? ["0.0.0.0/0", "::/0"] : ["0.0.0.0/0"], "persistent-keepalive": keepalive,
            "mtu": mtu, "udp": true, "workers": 1, "remote-dns-resolve": false]
        if account.reserved.count == 3 { proxy["reserved"] = account.reserved.map(Int.init) }
        if ipv6 { proxy["ipv6"] = account.ipv6 }
        if endpoint.kind == .awg { proxy["amnezia-wg-option"] = awgOptions }
        return proxy
    }

    static func render(endpoints: [WARPEndpoint], selected: WARPEndpoint, account: WARPAccount, tunnel: Bool,
        family: IPAddressFamily = .ipv4, settings: UserSettings? = nil, probePorts: [UInt16] = [], coarse: Bool = false,
        routing: RoutingSnapshot? = nil, routingDownloadPort: UInt16? = nil) throws -> String {
        var configuration = try (settings ?? UserSettings()).validated()
        configuration.addressFamily = family
        configuration.tunnelProtocol = selected.kind
        if settings == nil, let route = selected.route { configuration.warpLayers = route.layers }
        guard account.isRegistered, account.kind == selected.kind, !endpoints.isEmpty, endpoints.contains(selected),
              endpoints.allSatisfy({ $0.matches(configuration) }) else {
            throw WARPError.message("测试配置必须使用同一种协议的有效节点。")
        }
        let ipv6 = family == .ipv6
        guard !ipv6 || IPv6Address(account.ipv6) != nil else {
            throw WARPError.message("Cloudflare 注册身份缺少有效的 IPv6 地址，无法建立 IPv6 隧道。")
        }
        let custom = configuration.doNotSetDNS ? [] : try configuration.dnsServers()
        // The WARP transport already encrypts DNS. UDP inside it avoids an extra TLS cold start.
        let servers = custom.isEmpty ? ["1.1.1.1"] : custom
        let protectedDNS = configuration.doNotSetDNS || configuration.dnsLeakProtection
        let routed: (String) -> String = { protectedDNS ? $0 + "#" + selected.name : $0 }
        var proxies = try proxyDefinitions(endpoints: endpoints, account: account, family: family, mtu: configuration.effectiveMTU)
        var config: [String: Any] = [
            "mode": "rule", "log-level": {
                #if DEBUG
                return "debug"
                #else
                return "warning"
                #endif
            }(), "ipv6": ipv6,
            "allow-lan": false, "bind-address": "127.0.0.1", "mixed-port": 0, "socks-port": 0, "port": 0,
            "authentication": [], "skip-auth-prefixes": [],
            // The SDK starts its Unix API in application mode only when a controller is configured.
            // Port 0 allocates a short-lived loopback port; the Unix API stays inside the app sandbox.
            "external-controller": tunnel ? "" : "127.0.0.1:0",
            "secret": UUID().uuidString,
            "find-process-mode": "off", "geo-auto-update": false,
            "profile": ["store-selected": false, "store-fake-ip": tunnel],
            "dns": ["enable": true, "ipv6": ipv6, "cache-max-size": tunnel ? 256 : 1024, "enhanced-mode": configuration.doNotSetDNS ? "redir-host" : "fake-ip",
                    "fake-ip-range": "198.18.0.1/16",
                    "fake-ip-range6": "fc00::/18",
                    "nameserver": servers.map(routed),
                    "default-nameserver": protectedDNS ? [routed("1.1.1.1")] : ["system"],
                    "proxy-server-nameserver": protectedDNS ? [routed("1.1.1.1")] : ["system"]],
            "tun": ["enable": tunnel, "stack": "gvisor", "auto-route": false,
                    "auto-detect-interface": false, "mtu": configuration.effectiveMTU,
                    "inet4-address": ["198.18.0.1/30"], "inet6-address": ["fdfe:dcba:9876::1/126"],
                    "udp-timeout": 30, "dns-hijack": configuration.doNotSetDNS ? [] : ["any:53"]],
            "proxies": proxies, "rules": ["MATCH,\(selected.name)"]
        ]
        if tunnel, configuration.routing.mode == .split, let routing, routing.region == configuration.routing.region {
            config["rule-providers"] = routing.ruleProviders()
            config["rules"] = routing.rules(egress: selected.name)
        }
        if let routingDownloadPort {
            guard !tunnel, routingDownloadPort != 0, probePorts.isEmpty, endpoints.count == 1 else {
                throw WARPError.message("无效的规则下载代理配置。")
            }
            config["mixed-port"] = Int(routingDownloadPort)
            config["rules"] = ["DOMAIN,\(RoutingManifest.host),\(selected.name)", "MATCH,REJECT"]
        }
        if !probePorts.isEmpty {
            guard !tunnel, probePorts.count == endpoints.count, probePorts.count <= 10,
                  !probePorts.contains(0), Set(probePorts).count == probePorts.count else {
                throw WARPError.message("测试配置必须使用同一种协议的有效节点。")
            }
            let targets = Set(endpoints.map(\.name))
            for i in proxies.indices where (proxies[i]["name"] as? String).map(targets.contains) == true {
                proxies[i]["remote-dns-resolve"] = true
                proxies[i]["dns"] = [servers.first ?? "1.1.1.1"]
                if selected.kind == .masque {
                    proxies[i]["handshake-timeout"] = coarse ? min(4, configuration.probeTimeout) : configuration.probeTimeout
                }
            }
            config["proxies"] = proxies
            config["listeners"] = zip(probePorts, endpoints).enumerated().map { i, pair -> [String: Any] in
                ["name": "trace-\(i)", "type": "tunnel", "listen": "127.0.0.1", "port": Int(pair.0),
                 "network": ["tcp"], "target": "www.cloudflare.com:443", "proxy": pair.1.name]
            }
            config["rules"] = ["MATCH,REJECT"]
        }
        // YAML's JSON subset does not accept Foundation's optional escaped slash (\/).
        return String(decoding: try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys, .withoutEscapingSlashes]), as: UTF8.self)
    }
}

enum WARPError: LocalizedError {
    case message(LocalizedText)
    var errorDescription: String? { if case let .message(message) = self { return message.localized() }; return nil }
}

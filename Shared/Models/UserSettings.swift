import CryptoKit
import Foundation
import Network

struct UserSettings: Codable, Equatable, Sendable {
    enum Theme: String, Codable, CaseIterable, Identifiable, Sendable {
        case system, light, dark
        var id: String { rawValue }
        var label: String { switch self { case .system: return "跟随系统"; case .light: return "浅色"; case .dark: return "深色" } }
    }
    enum ProtocolPreference: String, Codable, CaseIterable, Identifiable, Sendable {
        case auto, awg, wg
        var id: String { rawValue }
        var label: String {
            switch self {
            case .auto: return "自动推荐"
            case .awg: return "AmneziaWG"
            case .wg: return "WireGuard"
            }
        }
        var concreteProtocol: WARPProtocol? {
            switch self {
            case .auto: return nil
            case .awg: return .awg
            case .wg: return .wg
            }
        }
        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .auto
        }
    }
    enum TrafficDisplayPeriod: String, Codable, CaseIterable, Identifiable, Sendable {
        case today, week7, month, total
        var id: String { rawValue }
        var label: String {
            switch self {
            case .today: return "今日"
            case .week7: return "近 7 天"
            case .month: return "本月"
            case .total: return "累计"
            }
        }
        var heroTitle: String {
            switch self {
            case .today: return "今日总流量"
            case .week7: return "近 7 天总流量"
            case .month: return "本月总流量"
            case .total: return "累计总流量"
            }
        }
        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .month
        }
    }
    enum Strength: String, Codable, CaseIterable, Identifiable, Sendable {
        case low, medium, high
        var id: String { rawValue }
        var label: String { switch self { case .low: return "低"; case .medium: return "中"; case .high: return "高" } }
        var candidates: Int { switch self { case .low: return 48; case .medium: return 112; case .high: return 224 } }
        var workers: Int { switch self { case .low: return 6; case .medium: return 8; case .high: return 10 } }
        var desiredResults: Int { switch self { case .low: return 3; case .medium: return 6; case .high: return 10 } }
        var budgetSeconds: Int { switch self { case .low: return 30; case .medium: return 65; case .high: return 130 } }
        var historyHints: Int { switch self { case .low: return 1; case .medium: return 2; case .high: return 4 } }
        var cacheSize: Int { switch self { case .low: return 3; case .medium: return 6; case .high: return 10 } }
        var minimumRounds: Int { switch self { case .low: return 2; case .medium: return 2; case .high: return 3 } }

        // Only used to validate records persisted by older app versions.
        var rounds: Int { switch self { case .low: return 5; case .medium: return 8; case .high: return 12 } }
        var requiredSuccesses: Int { switch self { case .low: return 4; case .medium: return 7; case .high: return 11 } }
        var downloadRounds: Int { switch self { case .low: return 2; case .medium: return 3; case .high: return 4 } }
        var jitterFactor: Double { switch self { case .low: return 0.75; case .medium: return 0.6; case .high: return 0.5 } }
        var speedConsistency: Double { switch self { case .low: return 0.4; case .medium: return 0.55; case .high: return 0.7 } }
        var maximumRounds: Int { minimumRounds + 2 }
    }
    static let defaultCacheDays = 7
    static let validCacheDays = 1...36_500
    static let secondsPerDay: TimeInterval = 86_400
    var protocolPreference: ProtocolPreference = .auto
    var tunnelProtocol: WARPProtocol = .awg
    var autoFailover = true
    var routing = RoutingPreferences()
    var theme: Theme = .system
    var language: AppLanguage = AppLanguage.system.resolved
    var addressFamily: IPAddressFamily = .ipv4
    var mtu = 0
    var customDNS = ""
    var dnsLeakProtection = true
    var doNotSetDNS = false
    var strength: Strength = .medium
    var autoConnectAfterOptimization = false
    var cacheDays = Self.defaultCacheDays
    var cacheNeverExpires = false
    var probeTimeout = 5
    var trafficStatsEnabled = true
    var trafficDisplayPeriod: TrafficDisplayPeriod = .month
    var trafficBillingDay = 1
    var trafficSplitNetworkType = true
    init() {}
    enum CodingKeys: String, CodingKey {
        case protocolPreference, tunnelProtocol, autoFailover, theme, language, addressFamily, mtu, customDNS, dnsLeakProtection, doNotSetDNS, strength, cacheDays, cacheNeverExpires, probeTimeout
        case autoConnectAfterOptimization, routing
        case trafficStatsEnabled, trafficDisplayPeriod, trafficBillingDay, trafficSplitNetworkType
    }
    private enum LegacyCodingKeys: String, CodingKey { case cacheHours }
    init(from decoder: Decoder) throws {
        self.init()
        let c = try decoder.container(keyedBy: CodingKeys.self)
        protocolPreference = try c.decodeIfPresent(ProtocolPreference.self, forKey: .protocolPreference) ?? protocolPreference
        tunnelProtocol = try c.decodeIfPresent(WARPProtocol.self, forKey: .tunnelProtocol) ?? tunnelProtocol
        autoFailover = try c.decodeIfPresent(Bool.self, forKey: .autoFailover) ?? autoFailover
        routing = try c.decodeIfPresent(RoutingPreferences.self, forKey: .routing) ?? routing
        theme = try c.decodeIfPresent(Theme.self, forKey: .theme) ?? theme
        language = try c.decodeIfPresent(AppLanguage.self, forKey: .language) ?? .system
        addressFamily = try c.decodeIfPresent(IPAddressFamily.self, forKey: .addressFamily) ?? addressFamily
        mtu = try c.decodeIfPresent(Int.self, forKey: .mtu) ?? mtu
        customDNS = try c.decodeIfPresent(String.self, forKey: .customDNS) ?? customDNS
        dnsLeakProtection = try c.decodeIfPresent(Bool.self, forKey: .dnsLeakProtection) ?? dnsLeakProtection
        doNotSetDNS = try c.decodeIfPresent(Bool.self, forKey: .doNotSetDNS) ?? doNotSetDNS
        strength = try c.decodeIfPresent(Strength.self, forKey: .strength) ?? strength
        autoConnectAfterOptimization = try c.decodeIfPresent(Bool.self, forKey: .autoConnectAfterOptimization) ?? autoConnectAfterOptimization
        let legacyHours = try decoder.container(keyedBy: LegacyCodingKeys.self).decodeIfPresent(Int.self, forKey: .cacheHours)
        cacheDays = try c.decodeIfPresent(Int.self, forKey: .cacheDays) ?? Self.daysForLegacyCache(hours: legacyHours)
        cacheNeverExpires = try c.decodeIfPresent(Bool.self, forKey: .cacheNeverExpires) ?? (legacyHours == 0)
        probeTimeout = try c.decodeIfPresent(Int.self, forKey: .probeTimeout) ?? probeTimeout
        trafficStatsEnabled = try c.decodeIfPresent(Bool.self, forKey: .trafficStatsEnabled) ?? trafficStatsEnabled
        trafficDisplayPeriod = try c.decodeIfPresent(TrafficDisplayPeriod.self, forKey: .trafficDisplayPeriod) ?? trafficDisplayPeriod
        trafficBillingDay = try c.decodeIfPresent(Int.self, forKey: .trafficBillingDay) ?? trafficBillingDay
        trafficSplitNetworkType = try c.decodeIfPresent(Bool.self, forKey: .trafficSplitNetworkType) ?? trafficSplitNetworkType
    }
    private static func daysForLegacyCache(hours: Int?) -> Int {
        switch hours {
        case 12, 24: return 1
        case 48: return 2
        default: return defaultCacheDays
        }
    }
    var effectiveMTU: Int { mtu == 0 ? 1280 : mtu }
    var protocolKey: String { tunnelProtocol.rawValue }
    var connectionSettings: Self { self }
    var cacheDurationLabel: String { cacheDurationText.source }
    var cacheDurationText: LocalizedText {
        if cacheNeverExpires { return "永不过期" }
        return cacheDays == 1 ? "1 天" : "\(cacheDays) 天"
    }
    var cacheLifetime: TimeInterval { cacheNeverExpires ? .infinity : TimeInterval(cacheDays) * Self.secondsPerDay }
    func cacheExpiry(from start: Date) -> Date { cacheNeverExpires ? .distantFuture : start.addingTimeInterval(cacheLifetime) }
    func withCachePolicy(from latest: Self?) -> Self {
        guard let latest else { return self }
        var value = self
        value.cacheDays = latest.cacheDays
        value.cacheNeverExpires = latest.cacheNeverExpires
        return value
    }

    func validated() throws -> Self {
        guard mtu == 0 || (1280...1500).contains(mtu) else { throw WARPError.message("MTU 请填写 0（自动），或 1280–1500 的整数。") }
        guard Self.validCacheDays.contains(cacheDays) else { throw WARPError.message("缓存有效期请输入 1 至 36500 天的整数。") }
        guard (1...30).contains(probeTimeout) else { throw WARPError.message("探测超时应为 1–30 秒。") }
        guard !(doNotSetDNS && dnsLeakProtection) else { throw WARPError.message("保留系统 DNS 时无法同时启用 DNS 防泄漏。") }
        if !doNotSetDNS { _ = try dnsServers() }
        var value = self
        value.trafficBillingDay = max(1, min(28, trafficBillingDay))
        value.language = language.resolved
        return value
    }

    func dnsServers() throws -> [String] {
        let entries = customDNS.split(whereSeparator: { $0.isWhitespace || $0 == "," || $0 == "，" }).map(String.init)
        guard entries.count <= 8 else { throw WARPError.message("自定义 DNS 最多填写 8 个地址。") }
        var result: [String] = []
        for entry in entries {
            let text = entry.contains("://") ? entry : IPAddressFamily.ipv6.contains(entry) ? "udp://[\(entry)]" : "udp://\(entry)"
            guard let url = URLComponents(string: text), let scheme = url.scheme?.lowercased(),
                  ["udp", "tcp", "tls", "https", "quic"].contains(scheme), let rawHost = url.host,
                  !rawHost.isEmpty, url.user == nil, url.password == nil, url.fragment == nil, url.query == nil,
                  url.port.map({ (1...65535).contains($0) }) ?? true,
                  scheme == "https" || url.path.isEmpty else { throw WARPError.message("DNS 地址无效：\(entry)。支持 IP、IP:端口，以及 udp/tcp/tls/https/quic 地址。") }
            let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            let validHost = IPAddressFamily.allCases.contains { $0.contains(host) }
                || (host.count <= 253 && host.contains(".") && !host.allSatisfy { $0.isNumber || $0 == "." } && host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy {
                    !$0.isEmpty && $0.count <= 63 && $0.first != "-" && $0.last != "-"
                    && $0.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
                })
            guard validHost, !host.contains("%") else { throw WARPError.message("DNS 服务器地址无效：\(entry)") }
            var normalized = url
            normalized.scheme = scheme
            if scheme == "https" && url.path.isEmpty { normalized.path = "/dns-query" }
            guard let value = normalized.string else { throw WARPError.message("DNS 地址无法解析。") }
            if !result.contains(value) { result.append(value) }
        }
        return result
    }

    var measurementFingerprint: String {
        let components = ["warp-trace-v4", connectionSettings.addressFamily.rawValue, String(effectiveMTU), doNotSetDNS ? "system-dns" : ((try? dnsServers().joined(separator: ",")) ?? customDNS),
            String(dnsLeakProtection), String(doNotSetDNS), strength.rawValue, String(probeTimeout)]
        return SHA256.hash(data: Data(components.joined(separator: "|").utf8)).map { String(format: "%02x", $0) }.joined()
    }
    var supportsLegacyCache: Bool {
        var defaults = Self(); defaults.addressFamily = addressFamily
        return measurementFingerprint == defaults.measurementFingerprint
    }
    static func load(root: URL? = nil) throws -> Self {
        let directory = try root ?? WARPConfiguration.container()
        let url = directory.appendingPathComponent("settings.json")
        if FileManager.default.fileExists(atPath: url.path) {
            let decoded = try JSONDecoder().decode(Self.self, from: Data(contentsOf: url))
            let value = try decoded.validated()
            if decoded.language == .system { try value.save(root: root) }
            return value
        }
        var value = Self()
        let legacy = directory.appendingPathComponent("network-preferences.json")
        if let data = try? Data(contentsOf: legacy), let preferences = try? JSONDecoder().decode(NetworkPreferences.self, from: data) {
            value.addressFamily = preferences.addressFamily
        }
        if let raw = UserDefaults.standard.string(forKey: "selectedProtocol"), let kind = WARPProtocol(rawValue: raw) { value.tunnelProtocol = kind }
        try value.save(root: root)
        return value
    }
    func save(root: URL? = nil) throws {
        let validated = try validated()
        let directory = try root ?? WARPConfiguration.container()
        try JSONEncoder().encode(validated).write(to: directory.appendingPathComponent("settings.json"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        if root == nil { validated.language.persistSelection() }
    }
}

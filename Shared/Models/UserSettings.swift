import CryptoKit
import Foundation
import Security
import Network

struct UserSettings: Codable, Equatable, Sendable {
    enum AccountMode: String, Codable, CaseIterable, Identifiable, Sendable {
        case auto, personal
        var id: String { rawValue }
        var label: String {
            switch self {
            case .auto: return "自动获取"
            case .personal: return "我的账号"
            }
        }
        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .auto
        }
    }
    enum Theme: String, Codable, CaseIterable, Identifiable, Sendable {
        case system, light, dark
        var id: String { rawValue }
        var label: String { switch self { case .system: return "跟随系统"; case .light: return "浅色"; case .dark: return "深色" } }
    }
    enum PrivacyProtectionMode: String, Codable, CaseIterable, Identifiable, Sendable {
        case off, standard, strict
        var id: String { rawValue }
        var label: String {
            switch self {
            case .off: return "关闭"
            case .standard: return "标准"
            case .strict: return "强力"
            }
        }
        var badgeLabel: String {
            switch self {
            case .off: return "已关闭"
            case .standard: return "标准保护"
            case .strict: return "强力保护"
            }
        }
        var homeShortCaption: String {
            switch self {
            case .off: return "普通连接 · 追求极致兼容"
            case .standard: return "日常推荐 · 安全流畅兼顾"
            case .strict: return "高度防护 · 严密保护隐私"
            }
        }
        var summaryText: String {
            switch self {
            case .off: return "仅使用普通网络解析，适合公司或校园内网排查故障时临时使用"
            case .standard: return "全程加密网址解析，隐藏访问记录，不影响网速和局域网"
            case .strict: return "全局模式下断线锁网防偷跑；分流直连下强制加密代理 DNS，兼顾国内直连速度"
            }
        }
        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .standard
        }
    }
    enum ProtocolPreference: String, Codable, CaseIterable, Identifiable, Sendable {
        case auto, awg, wg, glados
        var id: String { rawValue }
        var label: String {
            switch self {
            case .auto: return "自动推荐"
            case .awg: return "AmneziaWG"
            case .wg: return "WireGuard"
            case .glados: return "AnyTLS"
            }
        }
        var concreteProtocol: WARPProtocol? {
            switch self {
            case .auto, .glados: return nil
            case .awg: return .awg
            case .wg: return .wg
            }
        }
        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .auto
        }
    }
    struct NotificationSettings: Codable, Equatable, Sendable {
        var isEnabled: Bool = false
        var periodicReportEnabled: Bool = true
        var periodicIntervalMinutes: Int = 30
        var trafficMilestoneEnabled: Bool = true
        var trafficMilestoneMB: Int = 500
        var replacePreviousReport: Bool = true
        var importantAlertsEnabled: Bool = true
        var quietHoursEnabled: Bool = false
        var quietStartHour: Int = 23
        var quietEndHour: Int = 7
        var soundEnabled: Bool = true

        init() {}

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            isEnabled = try c.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? false
            periodicReportEnabled = try c.decodeIfPresent(Bool.self, forKey: .periodicReportEnabled) ?? true
            periodicIntervalMinutes = try c.decodeIfPresent(Int.self, forKey: .periodicIntervalMinutes) ?? 30
            trafficMilestoneEnabled = try c.decodeIfPresent(Bool.self, forKey: .trafficMilestoneEnabled) ?? true
            trafficMilestoneMB = try c.decodeIfPresent(Int.self, forKey: .trafficMilestoneMB) ?? 500
            replacePreviousReport = try c.decodeIfPresent(Bool.self, forKey: .replacePreviousReport) ?? true
            importantAlertsEnabled = try c.decodeIfPresent(Bool.self, forKey: .importantAlertsEnabled) ?? true
            quietHoursEnabled = try c.decodeIfPresent(Bool.self, forKey: .quietHoursEnabled) ?? false
            quietStartHour = try c.decodeIfPresent(Int.self, forKey: .quietStartHour) ?? 23
            quietEndHour = try c.decodeIfPresent(Int.self, forKey: .quietEndHour) ?? 7
            soundEnabled = try c.decodeIfPresent(Bool.self, forKey: .soundEnabled) ?? true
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
    static let defaultProxyDoHURL = "https://dns.quad9.net/dns-query"
    static let defaultProxyDoHBootstrapIPs = ["9.9.9.9", "149.112.112.112"]
    static let defaultProxyDoHBootstrapIPv6 = ["2620:fe::fe", "9.9.9.9"]
    static let defaultDirectDoHURL = "https://223.5.5.5/dns-query"

    var protocolPreference: ProtocolPreference = .auto
    var tunnelProtocol: WARPProtocol = .awg
    var autoFailover = true
    var onDemandEnabled = false
    var routing = RoutingPreferences()
    var theme: Theme = .system
    var language: AppLanguage = AppLanguage.system.resolved
    var addressFamily: IPAddressFamily = .ipv4
    var mtu = 0
    struct CustomDNSEntry: Codable, Equatable, Identifiable, Sendable {
        var id: UUID = UUID()
        var name: String
        var addresses: [String]

        var joinedValue: String {
            addresses.joined(separator: "\n")
        }
    }

    var customDNS = ""
    var customDNSEntries: [CustomDNSEntry] = []
    var selectedDNSID: String = "quad9"
    var privacyMode: PrivacyProtectionMode = .standard
    var accountMode: AccountMode = .auto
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
    var notificationSettings = NotificationSettings()
    var selectedGLaDOSNodeID: String? = nil

    /// Backward-compatible view onto `privacyMode` (true for `.standard` and `.strict`, false for `.off`).
    var dnsLeakProtection: Bool {
        get { privacyMode != .off }
        set {
            if newValue {
                if privacyMode == .off { privacyMode = .standard }
            } else {
                privacyMode = .off
            }
        }
    }

    init() {}
    enum CodingKeys: String, CodingKey {
        case protocolPreference, tunnelProtocol, autoFailover, onDemandEnabled, theme, language, addressFamily, mtu, customDNS, privacyMode, accountMode, doNotSetDNS, strength, cacheDays, cacheNeverExpires, probeTimeout
        case autoConnectAfterOptimization, routing
        case trafficStatsEnabled, trafficDisplayPeriod, trafficBillingDay, trafficSplitNetworkType
        case customDNSEntries, selectedDNSID
        case notificationSettings
        case selectedGLaDOSNodeID
    }
    private enum LegacyCodingKeys: String, CodingKey { case cacheHours, dnsLeakProtection }
    init(from decoder: Decoder) throws {
        self.init()
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let legacy = try decoder.container(keyedBy: LegacyCodingKeys.self)
        protocolPreference = try c.decodeIfPresent(ProtocolPreference.self, forKey: .protocolPreference) ?? protocolPreference
        tunnelProtocol = try c.decodeIfPresent(WARPProtocol.self, forKey: .tunnelProtocol) ?? tunnelProtocol
        autoFailover = try c.decodeIfPresent(Bool.self, forKey: .autoFailover) ?? autoFailover
        onDemandEnabled = try c.decodeIfPresent(Bool.self, forKey: .onDemandEnabled) ?? onDemandEnabled
        routing = try c.decodeIfPresent(RoutingPreferences.self, forKey: .routing) ?? routing
        theme = try c.decodeIfPresent(Theme.self, forKey: .theme) ?? theme
        language = try c.decodeIfPresent(AppLanguage.self, forKey: .language) ?? .system
        addressFamily = try c.decodeIfPresent(IPAddressFamily.self, forKey: .addressFamily) ?? addressFamily
        mtu = try c.decodeIfPresent(Int.self, forKey: .mtu) ?? mtu
        customDNS = try c.decodeIfPresent(String.self, forKey: .customDNS) ?? customDNS
        customDNSEntries = try c.decodeIfPresent([CustomDNSEntry].self, forKey: .customDNSEntries) ?? []
        if let decodedDNSID = try c.decodeIfPresent(String.self, forKey: .selectedDNSID), !decodedDNSID.isEmpty {
            selectedDNSID = decodedDNSID
        } else {
            let trimmed = customDNS.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                selectedDNSID = "quad9"
            } else if trimmed == "https://dns.adguard-dns.com/dns-query" {
                selectedDNSID = "adguard"
            } else if trimmed == "https://dns.google/dns-query" {
                selectedDNSID = "google"
            } else {
                let parts = trimmed.split(whereSeparator: { $0.isWhitespace || $0 == "," || $0 == "，" }).map(String.init).filter { !$0.isEmpty }
                let firstHost = parts.first.flatMap { URLComponents(string: $0)?.host }.flatMap { $0.isEmpty ? nil : $0 }
                let migrated = CustomDNSEntry(name: firstHost ?? parts.first ?? "自定义解析", addresses: parts.isEmpty ? [trimmed] : parts)
                customDNSEntries.append(migrated)
                selectedDNSID = migrated.id.uuidString
            }
        }
        if let decodedPrivacy = try c.decodeIfPresent(PrivacyProtectionMode.self, forKey: .privacyMode) {
            privacyMode = decodedPrivacy
        } else if let legacyLeak = try legacy.decodeIfPresent(Bool.self, forKey: .dnsLeakProtection) {
            privacyMode = legacyLeak ? .standard : .off
        }
        accountMode = try c.decodeIfPresent(AccountMode.self, forKey: .accountMode) ?? accountMode
        doNotSetDNS = try c.decodeIfPresent(Bool.self, forKey: .doNotSetDNS) ?? doNotSetDNS
        strength = try c.decodeIfPresent(Strength.self, forKey: .strength) ?? strength
        autoConnectAfterOptimization = try c.decodeIfPresent(Bool.self, forKey: .autoConnectAfterOptimization) ?? autoConnectAfterOptimization
        let legacyHours = try legacy.decodeIfPresent(Int.self, forKey: .cacheHours)
        cacheDays = try c.decodeIfPresent(Int.self, forKey: .cacheDays) ?? Self.daysForLegacyCache(hours: legacyHours)
        cacheNeverExpires = try c.decodeIfPresent(Bool.self, forKey: .cacheNeverExpires) ?? (legacyHours == 0)
        probeTimeout = try c.decodeIfPresent(Int.self, forKey: .probeTimeout) ?? probeTimeout
        trafficStatsEnabled = try c.decodeIfPresent(Bool.self, forKey: .trafficStatsEnabled) ?? trafficStatsEnabled
        trafficDisplayPeriod = try c.decodeIfPresent(TrafficDisplayPeriod.self, forKey: .trafficDisplayPeriod) ?? trafficDisplayPeriod
        trafficBillingDay = try c.decodeIfPresent(Int.self, forKey: .trafficBillingDay) ?? trafficBillingDay
        trafficSplitNetworkType = try c.decodeIfPresent(Bool.self, forKey: .trafficSplitNetworkType) ?? trafficSplitNetworkType
        notificationSettings = try c.decodeIfPresent(NotificationSettings.self, forKey: .notificationSettings) ?? notificationSettings
        selectedGLaDOSNodeID = try c.decodeIfPresent(String.self, forKey: .selectedGLaDOSNodeID)
    }
    private static func daysForLegacyCache(hours: Int?) -> Int {
        switch hours {
        case 12, 24: return 1
        case 48: return 2
        default: return defaultCacheDays
        }
    }
    var effectiveMTU: Int { mtu == 0 ? 1280 : mtu }
    /// Safe path MTU: defaults to 1280 when set to auto (0) across Wi-Fi and cellular
    /// to match Cloudflare WARP's safe inner MTU and prevent IPv4 PPPoE/carrier PMTU blackholes.
    func effectiveMTU(for family: IPAddressFamily, isWiFi: Bool) -> Int {
        guard mtu == 0 else { return mtu }
        return 1280
    }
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

    static func validateDNSAddressList(_ rawAddresses: [String]) throws -> [String] {
        let cleaned = rawAddresses
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !cleaned.isEmpty else {
            throw WARPError.message("请至少填写 1 个解析地址。")
        }
        var probe = UserSettings()
        probe.customDNS = cleaned.joined(separator: "\n")
        _ = try probe.dnsServers()
        var seen = Set<String>()
        var ordered: [String] = []
        for item in cleaned where !seen.contains(item) {
            seen.insert(item)
            ordered.append(item)
        }
        return ordered
    }

    /// User-configured DoH (`https://...`) endpoint, if any.
    func preferredProxyDoHURL() -> URL? {
        guard let servers = try? dnsServers() else { return nil }
        for entry in servers where entry.lowercased().hasPrefix("https://") {
            if let url = URL(string: entry) { return url }
        }
        return nil
    }

    /// User-configured DoT (`tls://...`) server hostname, if any.
    func preferredProxyDoTServerName() -> String? {
        guard let servers = try? dnsServers() else { return nil }
        for entry in servers where entry.lowercased().hasPrefix("tls://") {
            if let host = URLComponents(string: entry)?.host?.trimmingCharacters(in: CharacterSet(charactersIn: "[]")), !host.isEmpty {
                return host
            }
        }
        return nil
    }

    /// All IPv4/IPv6 literal addresses extracted from `customDNS`.
    func customDNSIPs() -> [String] {
        ((try? dnsServers()) ?? []).compactMap { entry -> String? in
            guard let raw = URLComponents(string: entry)?.host else { return nil }
            let host = raw.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            return IPAddressFamily.allCases.contains { $0.contains(host) } ? host : nil
        }
    }

    /// All IPv4 literal addresses extracted from `customDNS`.
    func customIPv4DNSServers() -> [String] {
        customDNSIPs().filter { IPAddressFamily.ipv4.contains($0) }
    }

    var measurementFingerprint: String {
        let components = ["warp-trace-v5", connectionSettings.addressFamily.rawValue, String(effectiveMTU), doNotSetDNS ? "system-dns" : ((try? dnsServers().joined(separator: ",")) ?? customDNS),
            String(doNotSetDNS), strength.rawValue, String(probeTimeout)]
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
            let validated = try decoded.validated()
            if decoded.language == .system {
                try? validated.save(root: root)
            }
            return validated
        }
        var value = Self()
        let legacy = directory.appendingPathComponent("network-preferences.json")
        if let data = try? Data(contentsOf: legacy), let preferences = try? JSONDecoder().decode(NetworkPreferences.self, from: data) {
            value.addressFamily = preferences.addressFamily
        }
        if let raw = AppGroupPreferences.shared.string(forKey: "selectedProtocol"), let kind = WARPProtocol(rawValue: raw) { value.tunnelProtocol = kind }
        try value.save(root: root)
        return value
    }
    func save(root: URL? = nil) throws {
        let validated = try validated()
        let directory = try root ?? WARPConfiguration.container()
        try CrossProcessFileLock.withLock(at: directory.appendingPathComponent(".settings.lock")) {
            try JSONEncoder().encode(validated).write(to: directory.appendingPathComponent("settings.json"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
        if root == nil { validated.language.persistSelection() }
    }


    /// Preferred in-tunnel DNS-over-TLS endpoint (IP, SNI host, port) for split-mode encrypted fallback.
    func preferredInTunnelDoTEndpoint() -> (ip: String, sni: String, port: UInt16) {
        if let custom = (try? dnsServers())?.first, let comp = URLComponents(string: custom), let host = comp.host {
            let cleanHost = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            let scheme = (comp.scheme ?? "").lowercased()
            if scheme == "tls" {
                let port = UInt16(comp.port ?? 853)
                if IPAddressFamily.ipv4.contains(cleanHost) {
                    return (cleanHost, cleanHost, port)
                }
                if cleanHost.contains("quad9") { return ("9.9.9.9", cleanHost, port) }
                if cleanHost.contains("cloudflare") || cleanHost == "one.one.one.one" { return ("1.1.1.1", cleanHost, port) }
                if cleanHost.contains("google") { return ("8.8.8.8", cleanHost, port) }
                if cleanHost.contains("adguard") { return ("94.140.14.14", cleanHost, port) }
            } else if scheme == "https" {
                if cleanHost.contains("cloudflare") { return ("1.1.1.1", "cloudflare-dns.com", 853) }
                if cleanHost.contains("google") { return ("8.8.8.8", "dns.google", 853) }
                if cleanHost.contains("adguard") { return ("94.140.14.14", "dns.adguard-dns.com", 853) }
            }
        }
        return ("9.9.9.9", "dns.quad9.net", 853)
    }
}


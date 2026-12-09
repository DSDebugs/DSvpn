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
        var summaryText: String {
            switch self {
            case .off: return "仅使用普通网络解析，适合公司或校园内网排查故障时临时使用"
            case .standard: return "全程加密网址解析，隐藏访问记录，不影响网速和局域网"
            case .strict: return "断线时自动锁网防偷跑，更安全；可能影响隔空投送与局域网"
            }
        }
        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .standard
        }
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
    var customDNS = ""
    var privacyMode: PrivacyProtectionMode = .standard
    var accountMode: AccountMode = .auto
    var exitProxyEnabled = false
    var exitProxyHost = ""
    var exitProxyPort = 1080
    var exitProxyUsername = ""
    var exitProxyPassword = ""
    var exitProxyBlockQuicUDP = true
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
        case exitProxyEnabled, exitProxyHost, exitProxyPort, exitProxyUsername, exitProxyPassword, exitProxyBlockQuicUDP
        case trafficStatsEnabled, trafficDisplayPeriod, trafficBillingDay, trafficSplitNetworkType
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
        if let decodedPrivacy = try c.decodeIfPresent(PrivacyProtectionMode.self, forKey: .privacyMode) {
            privacyMode = decodedPrivacy
        } else if let legacyLeak = try legacy.decodeIfPresent(Bool.self, forKey: .dnsLeakProtection) {
            privacyMode = legacyLeak ? .standard : .off
        }
        accountMode = try c.decodeIfPresent(AccountMode.self, forKey: .accountMode) ?? accountMode
        exitProxyEnabled = try c.decodeIfPresent(Bool.self, forKey: .exitProxyEnabled) ?? exitProxyEnabled
        exitProxyHost = try c.decodeIfPresent(String.self, forKey: .exitProxyHost) ?? exitProxyHost
        exitProxyPort = try c.decodeIfPresent(Int.self, forKey: .exitProxyPort) ?? exitProxyPort
        exitProxyUsername = try c.decodeIfPresent(String.self, forKey: .exitProxyUsername) ?? exitProxyUsername
        exitProxyPassword = try c.decodeIfPresent(String.self, forKey: .exitProxyPassword) ?? exitProxyPassword
        exitProxyBlockQuicUDP = try c.decodeIfPresent(Bool.self, forKey: .exitProxyBlockQuicUDP) ?? exitProxyBlockQuicUDP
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
    }
    private static func daysForLegacyCache(hours: Int?) -> Int {
        switch hours {
        case 12, 24: return 1
        case 48: return 2
        default: return defaultCacheDays
        }
    }
    var effectiveMTU: Int { mtu == 0 ? 1280 : mtu }
    /// Smart path MTU: uses 1380 on IPv4 Wi-Fi when set to auto (0) to reduce packet fragmentation overhead,
    /// while keeping 1280 on cellular or IPv6 paths for maximum compatibility.
    func effectiveMTU(for family: IPAddressFamily, isWiFi: Bool) -> Int {
        guard mtu == 0 else { return mtu }
        return (family == .ipv4 && isWiFi) ? 1380 : 1280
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
        let trimmedExitHost = exitProxyHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if exitProxyEnabled {
            guard Self.isValidExitProxyHost(trimmedExitHost), (1...65535).contains(exitProxyPort) else {
                throw WARPError.message("启用双跳出口时请填写有效的服务器 IP 或域名，以及 1–65535 端口。")
            }
        }
        var value = self
        value.exitProxyHost = trimmedExitHost
        value.exitProxyPort = max(1, min(65535, exitProxyPort))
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
            var value = try decoded.validated()
            let hadLegacyPlaintextPassword = !value.exitProxyPassword.isEmpty
            if hadLegacyPlaintextPassword {
                ExitProxySecretStore.save(value.exitProxyPassword, root: root)
            } else {
                value.exitProxyPassword = ExitProxySecretStore.load(root: root)
            }
            if decoded.language == .system || hadLegacyPlaintextPassword {
                try value.save(root: root)
            }
            return value
        }
        var value = Self()
        let legacy = directory.appendingPathComponent("network-preferences.json")
        if let data = try? Data(contentsOf: legacy), let preferences = try? JSONDecoder().decode(NetworkPreferences.self, from: data) {
            value.addressFamily = preferences.addressFamily
        }
        if let raw = UserDefaults.standard.string(forKey: "selectedProtocol"), let kind = WARPProtocol(rawValue: raw) { value.tunnelProtocol = kind }
        value.exitProxyPassword = ExitProxySecretStore.load(root: root)
        try value.save(root: root)
        return value
    }
    func save(root: URL? = nil) throws {
        let validated = try validated()
        ExitProxySecretStore.save(validated.exitProxyPassword, root: root)
        var diskCopy = validated
        // Never persist plaintext exitProxyPassword in settings.json; stored in Keychain/protected secret store.
        diskCopy.exitProxyPassword = ""
        let directory = try root ?? WARPConfiguration.container()
        try JSONEncoder().encode(diskCopy).write(to: directory.appendingPathComponent("settings.json"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        if root == nil { validated.language.persistSelection() }
    }

    static func isValidExitProxyHost(_ raw: String) -> Bool {
        let host = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, host.count <= 253, !host.contains("://"), !host.contains("/"), !host.contains(" "), !host.contains("%") else {
            return false
        }
        if IPAddressFamily.ipv4.contains(host) { return true }
        guard host.contains("."), !host.allSatisfy({ $0.isNumber || $0 == "." }) else { return false }
        return host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            !label.isEmpty && label.count <= 63 && label.first != "-" && label.last != "-"
            && label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
        }
    }

    /// Whether a usable double-hop exit SOCKS5 proxy is enabled and configured.
    var hasActiveExitProxy: Bool {
        exitProxyEnabled && !exitProxyHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && (1...65535).contains(exitProxyPort)
    }

    var exitProxySummaryText: String {
        let host = exitProxyHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard exitProxyEnabled, !host.isEmpty else { return "关闭" }
        return "\(host):\(exitProxyPort)"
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

/// Stores the double-hop SOCKS5 exit proxy password outside `settings.json`,
/// using the shared Keychain Access Group with a 0o600 protected fallback for self-signed builds or offline test roots.
enum ExitProxySecretStore {
    private static let service = AppIdentity.bundleID + ".exit-proxy"
    private static let account = "socks5-password"

    private static func keychainQuery() -> [String: Any]? {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let group = AppIdentity.effectiveKeychainGroup, !group.isEmpty {
            q[kSecAttrAccessGroup as String] = group
        }
        return q
    }

    private static func fallbackURL(root: URL?) -> URL? {
        let dir = root ?? (try? WARPConfiguration.container())
        return dir?.appendingPathComponent(".exit-proxy-secret")
    }

    static func load(root: URL? = nil) -> String {
        if root == nil, var query = keychainQuery() {
            query[kSecReturnData as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &item)
            if status == errSecSuccess, let data = item as? Data, let value = String(data: data, encoding: .utf8) {
                return value
            }
        }
        if let url = fallbackURL(root: root),
           let data = try? Data(contentsOf: url),
           let value = String(data: data, encoding: .utf8) {
            return value
        }
        return ""
    }

    static func save(_ password: String, root: URL? = nil) {
        if password.isEmpty {
            if root == nil, let query = keychainQuery() {
                SecItemDelete(query as CFDictionary)
            }
            if let url = fallbackURL(root: root) {
                try? FileManager.default.removeItem(at: url)
            }
            return
        }
        let data = Data(password.utf8)
        if root == nil, let query = keychainQuery() {
            let attrs: [String: Any] = [
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            ]
            var status = SecItemUpdate(query as CFDictionary, attrs as CFDictionary)
            if status == errSecItemNotFound {
                status = SecItemAdd(query.merging(attrs, uniquingKeysWith: { _, new in new }) as CFDictionary, nil)
            }
            if status == errSecSuccess {
                if let url = fallbackURL(root: nil) { try? FileManager.default.removeItem(at: url) }
                return
            }
        }
        if let url = fallbackURL(root: root) {
            try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        }
    }
}

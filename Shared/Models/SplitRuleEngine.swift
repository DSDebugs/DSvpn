import CryptoKit
import os
import Foundation
import NetworkExtension

enum RuleAction: String, Codable, CaseIterable, Identifiable, Sendable {
    case proxy, direct, reject
    var id: String { rawValue }
    var label: String {
        switch self {
        case .proxy: return "代理"
        case .direct: return "直连"
        case .reject: return "拒绝"
        }
    }
}

enum RuleUpdateInterval: String, Codable, CaseIterable, Identifiable, Sendable {
    case hours12, daily, days3, weekly, manual, custom
    var id: String { rawValue }
    var label: String {
        switch self {
        case .hours12: return "每 12 小时"
        case .daily: return "每天"
        case .days3: return "每 3 天"
        case .weekly: return "每周"
        case .manual: return "仅手动"
        case .custom: return "自定义"
        }
    }

    func seconds(customHours: Int) -> TimeInterval? {
        switch self {
        case .hours12: return 12 * 3600
        case .daily: return 24 * 3600
        case .days3: return 72 * 3600
        case .weekly: return 168 * 3600
        case .manual: return nil
        case .custom: return TimeInterval(max(1, min(720, customHours))) * 3600
        }
    }

    func shortDescription(customHours: Int) -> String {
        switch self {
        case .hours12: return "每 12 小时自动更新"
        case .daily: return "每天自动更新"
        case .days3: return "每 3 天自动更新"
        case .weekly: return "每周自动更新"
        case .manual: return "仅手动更新"
        case .custom: return "自定义 \(max(1, min(720, customHours))) 小时"
        }
    }
}

struct IPv4CIDR: Codable, Hashable, Sendable {
    let network: UInt32
    let prefix: UInt8

    init(network: UInt32, prefix: UInt8) {
        let p = min(prefix, 32)
        let mask: UInt32 = p == 0 ? 0 : (~UInt32(0) << (32 - UInt32(p)))
        self.network = network & mask
        self.prefix = p
    }

    init?(cidrString: String) {
        let trimmed = cidrString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        let ipPart = String(parts[0])
        let octets = ipPart.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in octets {
            guard let byte = UInt8(part) else { return nil }
            value = (value << 8) | UInt32(byte)
        }
        let prefix: UInt8
        if parts.count == 2 {
            guard let p = UInt8(parts[1]), p <= 32 else { return nil }
            prefix = p
        } else {
            prefix = 32
        }
        self.init(network: value, prefix: prefix)
    }

    var mask: UInt32 {
        prefix == 0 ? 0 : (~UInt32(0) << (32 - UInt32(prefix)))
    }

    var start: UInt32 { network }
    var end: UInt32 { network | ~mask }

    var addressString: String {
        "\((network >> 24) & 0xFF).\((network >> 16) & 0xFF).\((network >> 8) & 0xFF).\(network & 0xFF)"
    }

    var maskString: String {
        let m = mask
        return "\((m >> 24) & 0xFF).\((m >> 16) & 0xFF).\((m >> 8) & 0xFF).\(m & 0xFF)"
    }

    var neIPv4Route: NEIPv4Route {
        NEIPv4Route(destinationAddress: addressString, subnetMask: maskString)
    }

    @inline(__always)
    func contains(_ ip: UInt32) -> Bool {
        (ip & mask) == network
    }

    func overlaps(_ other: IPv4CIDR) -> Bool { start <= other.end && other.start <= end }

    /// Converts CIDRs into sorted, non-overlapping, coalesced closed intervals `[start, end]`.
    static func normalizedIntervals(from cidrs: [IPv4CIDR]) -> [(UInt32, UInt32)] {
        mergeIntervals(cidrs.map { ($0.start, $0.end) })
    }

    /// Merges overlapping or adjacent closed intervals `[start, end]`.
    static func mergeIntervals(_ raw: [(UInt32, UInt32)]) -> [(UInt32, UInt32)] {
        guard !raw.isEmpty else { return [] }
        // Subtraction output must be canonical before another priority layer consumes it.
        let sorted = raw.sorted { $0.0 < $1.0 || ($0.0 == $1.0 && $0.1 > $1.1) }
        var merged: [(UInt32, UInt32)] = []
        merged.reserveCapacity(sorted.count)
        for (s, e) in sorted {
            if let last = merged.last {
                if s <= last.1 || (last.1 < UInt32.max && s == last.1 + 1) {
                    if e > last.1 { merged[merged.count - 1].1 = e }
                    continue
                }
            }
            merged.append((s, e))
        }
        return merged
    }

    /// Subtracts sorted non-overlapping `removing` intervals from sorted non-overlapping `base` intervals.
    /// Guarantees higher-priority rule subscriptions override lower-priority ones cleanly.
    static func subtract(_ base: [(UInt32, UInt32)], removing: [(UInt32, UInt32)]) -> [(UInt32, UInt32)] {
        guard !base.isEmpty, !removing.isEmpty else { return base }
        var result: [(UInt32, UInt32)] = []
        result.reserveCapacity(base.count)
        var rIdx = 0
        for (bStart, bEnd) in base {
            var curStart = UInt64(bStart)
            let curEnd = UInt64(bEnd)
            while rIdx < removing.count && UInt64(removing[rIdx].1) < curStart {
                rIdx += 1
            }
            var k = rIdx
            while k < removing.count && curStart <= curEnd {
                let rStart = UInt64(removing[k].0)
                let rEnd = UInt64(removing[k].1)
                if rStart > curEnd { break }
                if rStart > curStart {
                    result.append((UInt32(curStart), UInt32(rStart - 1)))
                }
                if rEnd >= curEnd {
                    curStart = curEnd + 1
                    break
                }
                curStart = rEnd + 1
                k += 1
            }
            if curStart <= curEnd {
                result.append((UInt32(curStart), UInt32(curEnd)))
            }
        }
        return result
    }

    /// Route budgets belong at installation. Never widen across a gap or discard a rule.
    static func compact(_ cidrs: [IPv4CIDR], maxCount: Int) -> [IPv4CIDR] {
        compactIntervals(normalizedIntervals(from: cidrs), maxCount: maxCount)
    }

    static func compactIntervals(_ intervals: [(UInt32, UInt32)], maxCount: Int) -> [IPv4CIDR] {
        intervalsToCIDRs(mergeIntervals(intervals))
    }

    private static func intervalsToCIDRs(_ intervals: [(UInt32, UInt32)]) -> [IPv4CIDR] {
        var result: [IPv4CIDR] = []
        result.reserveCapacity(intervals.count * 2)
        for (start, end) in intervals {
            var cur = UInt64(start)
            let limit = UInt64(end)
            while cur <= limit {
                let trailingZeros = cur == 0 ? 32 : cur.trailingZeroBitCount
                var maxPrefix = 32 - min(32, trailingZeros)
                let remaining = limit - cur + 1
                while maxPrefix < 32 {
                    let blockSize = UInt64(1) << UInt64(32 - maxPrefix)
                    if blockSize <= remaining { break }
                    maxPrefix += 1
                }
                result.append(IPv4CIDR(network: UInt32(cur), prefix: UInt8(maxPrefix)))
                cur += UInt64(1) << UInt64(32 - maxPrefix)
            }
        }
        return result
    }
}

struct RuleSubscription: Codable, Equatable, Identifiable, Sendable {
    var id: UUID
    var name: String
    var url: String
    var action: RuleAction
    var enabled: Bool
    var updateInterval: RuleUpdateInterval
    var customIntervalHours: Int
    var isBuiltIn: Bool
    var lastUpdatedAt: Date?
    var ipCount: Int
    var domainCount: Int
    var lastError: String?

    var totalRuleCount: Int { ipCount + domainCount }

    var isDueForUpdate: Bool {
        guard enabled, let interval = updateInterval.seconds(customHours: customIntervalHours) else { return false }
        guard let lastUpdatedAt else { return true }
        return Date().timeIntervalSince(lastUpdatedAt) >= interval
    }

    var summarySubtitle: String {
        let countText: String
        if ipCount > 0 && domainCount > 0 {
            countText = "\(ipCount + domainCount) 条规则"
        } else if ipCount > 0 {
            countText = "\(ipCount) 条 IP"
        } else if domainCount > 0 {
            countText = "\(domainCount) 条域名"
        } else if isBuiltIn {
            countText = "内置 \(CNExcludedRoutes.cnCIDRs.count) 条兜底 IP"
        } else {
            countText = "待同步"
        }
        return "\(countText) · \(updateInterval.shortDescription(customHours: customIntervalHours))"
    }

    static let presetAdBlockID        = UUID(uuidString: "B101A001-7B22-4B39-A9D0-112233445566")!
    static let presetAIRulesID        = UUID(uuidString: "B101A002-7B22-4B39-A9D0-112233445566")!
    static let presetWeChatID         = UUID(uuidString: "B101A003-7B22-4B39-A9D0-112233445566")!
    static let presetAppleID          = UUID(uuidString: "B101A004-7B22-4B39-A9D0-112233445566")!
    static let presetCNDirectDomainID = UUID(uuidString: "B101A005-7B22-4B39-A9D0-112233445566")!
    static let builtInGeoIPCNID       = UUID(uuidString: "A54E2C11-7B22-4B39-A9D0-112233445566")!

    static let legacyGeoIPCNURL = "https://raw.githubusercontent.com/Hackl0us/GeoIP2-CN/release/CN-ip-cidr.txt"
    static let mirrorGeoIPCNURL = "https://cdn.jsdelivr.net/gh/Hackl0us/GeoIP2-CN@release/CN-ip-cidr.txt"

    static func defaultGeoIPCN() -> RuleSubscription {
        RuleSubscription(
            id: builtInGeoIPCNID,
            name: "GeoIP2-CN 中国直连",
            url: mirrorGeoIPCNURL,
            action: .direct,
            enabled: true,
            updateInterval: .days3,
            customIntervalHours: 72,
            isBuiltIn: true,
            lastUpdatedAt: nil,
            ipCount: 0,
            domainCount: 0,
            lastError: nil
        )
    }

    static func defaultPresets() -> [RuleSubscription] {
        [
            RuleSubscription(
                id: presetAdBlockID,
                name: "广告过滤",
                url: "https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/AWAvenue-Ads-Rule-Clash.yaml",
                action: .reject,
                enabled: true,
                updateInterval: .daily,
                customIntervalHours: 24,
                isBuiltIn: false,
                lastUpdatedAt: nil,
                ipCount: 0,
                domainCount: 0,
                lastError: nil
            ),
            RuleSubscription(
                id: presetAIRulesID,
                name: "AI 规则",
                url: "https://cdn.jsdelivr.net/gh/DustinWin/ruleset_geodata@clash-ruleset/ai.list",
                action: .proxy,
                enabled: true,
                updateInterval: .weekly,
                customIntervalHours: 168,
                isBuiltIn: false,
                lastUpdatedAt: nil,
                ipCount: 0,
                domainCount: 0,
                lastError: nil
            ),
            RuleSubscription(
                id: presetCNDirectDomainID,
                name: "国内直连",
                url: "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/direct.txt",
                action: .direct,
                enabled: true,
                updateInterval: .days3,
                customIntervalHours: 72,
                isBuiltIn: false,
                lastUpdatedAt: nil,
                ipCount: 0,
                domainCount: 0,
                lastError: nil
            ),
            RuleSubscription(
                id: presetAppleID,
                name: "苹果直连",
                url: "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/QuantumultX/Apple/Apple.list",
                action: .direct,
                enabled: true,
                updateInterval: .weekly,
                customIntervalHours: 168,
                isBuiltIn: false,
                lastUpdatedAt: nil,
                ipCount: 0,
                domainCount: 0,
                lastError: nil
            ),
            RuleSubscription(
                id: presetWeChatID,
                name: "微信直连",
                url: "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/QuantumultX/WeChat/WeChat.list",
                action: .direct,
                enabled: true,
                updateInterval: .weekly,
                customIntervalHours: 168,
                isBuiltIn: false,
                lastUpdatedAt: nil,
                ipCount: 0,
                domainCount: 0,
                lastError: nil
            ),
            defaultGeoIPCN()
        ]
    }
}

struct ParsedRuleSet: Codable, Sendable {
    let ipv4CIDRs: [IPv4CIDR]
    let exactDomains: [String]
    let domainSuffixes: [String]
    let domainKeywords: [String]

    var domainCount: Int { exactDomains.count + domainSuffixes.count + domainKeywords.count }
    var totalCount: Int { ipv4CIDRs.count + domainCount }
}

struct SplitRuleConfig: Codable, Equatable, Sendable {
    static let currentPresetSeedVersion = 3

    var subscriptions: [RuleSubscription]
    var finalAction: RuleAction
    var presetSeedVersion: Int?

    static func `default`() -> SplitRuleConfig {
        SplitRuleConfig(
            subscriptions: RuleSubscription.defaultPresets(),
            finalAction: .proxy,
            presetSeedVersion: currentPresetSeedVersion
        )
    }

    var enabledGroupCount: Int { subscriptions.filter(\.enabled).count }
    var enabledRuleCount: Int {
        subscriptions.filter(\.enabled).reduce(0) { sum, sub in
            if sub.totalRuleCount > 0 { return sum + sub.totalRuleCount }
            return sum + (sub.isBuiltIn ? CNExcludedRoutes.cnCIDRs.count : 0)
        }
    }
}

struct CompiledPacketFilter: Codable, Sendable {
    /// Valid 64-char lowercase hex SHA-256 fallback digest (satisfies `RoutingManifest.isDigest`).
    static let defaultRevision = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    var revision: String
    let finalAction: RuleAction
    let directIPv4: [IPv4CIDR]
    let proxyIPv4: [IPv4CIDR]
    let rejectIPv4: [IPv4CIDR]
    let rejectExactDomains: [String]
    let rejectDomainSuffixes: [String]
    let rejectDomainKeywords: [String]
    var directRuleName: String? = nil
    var proxyRuleName: String? = nil
    var rejectRuleName: String? = nil
    var directDomainSuffixes: [String]? = nil

    var directExactDomains: [String]? = nil
    var directDomainKeywords: [String]? = nil
    var proxyExactDomains: [String]? = nil
    var proxyDomainSuffixes: [String]? = nil
    var proxyDomainKeywords: [String]? = nil
    var domainGroups: [SplitDomainGroup]? = nil

    var effectiveDomainGroups: [SplitDomainGroup] {
        domainGroups ?? [
            SplitDomainGroup(action: .reject, exact: rejectExactDomains, suffix: rejectDomainSuffixes, keyword: rejectDomainKeywords),
            SplitDomainGroup(action: .proxy, exact: proxyExactDomains ?? [], suffix: proxyDomainSuffixes ?? [], keyword: proxyDomainKeywords ?? []),
            SplitDomainGroup(action: .direct, exact: directExactDomains ?? [], suffix: directDomainSuffixes ?? [], keyword: directDomainKeywords ?? [])
        ].filter { !$0.exact.isEmpty || !$0.suffix.isEmpty || !$0.keyword.isEmpty }
    }

    static func make(finalAction: RuleAction, ips: [[IPv4CIDR]], groups: [SplitDomainGroup], names: [String?], revision: String) -> Self {
        let direct = groups.filter { $0.action == .direct }, proxy = groups.filter { $0.action == .proxy }, reject = groups.filter { $0.action == .reject }
        return Self(revision: revision, finalAction: finalAction, directIPv4: ips[0], proxyIPv4: ips[1], rejectIPv4: ips[2],
                    rejectExactDomains: reject.flatMap(\.exact), rejectDomainSuffixes: reject.flatMap(\.suffix), rejectDomainKeywords: reject.flatMap(\.keyword),
                    directRuleName: names[0], proxyRuleName: names[1], rejectRuleName: names[2], directDomainSuffixes: direct.flatMap(\.suffix),
                    directExactDomains: direct.flatMap(\.exact), directDomainKeywords: direct.flatMap(\.keyword), proxyExactDomains: proxy.flatMap(\.exact),
                    proxyDomainSuffixes: proxy.flatMap(\.suffix), proxyDomainKeywords: proxy.flatMap(\.keyword), domainGroups: groups)
    }

    static func globalPassThrough() -> CompiledPacketFilter {
        CompiledPacketFilter(
            revision: defaultRevision,
            finalAction: .proxy,
            directIPv4: [],
            proxyIPv4: [],
            rejectIPv4: [],
            rejectExactDomains: [],
            rejectDomainSuffixes: [],
            rejectDomainKeywords: []
        )
    }

    /// Computes a deterministic 64-character lowercase hex SHA-256 digest of the compiled rule set.
    static func computeRevision(
        finalAction: RuleAction,
        directIPv4: [IPv4CIDR],
        proxyIPv4: [IPv4CIDR],
        rejectIPv4: [IPv4CIDR],
        rejectExactDomains: [String],
        rejectDomainSuffixes: [String],
        rejectDomainKeywords: [String]
    ) -> String {
        let policy = Self(revision: "", finalAction: finalAction, directIPv4: directIPv4, proxyIPv4: proxyIPv4, rejectIPv4: rejectIPv4,
                          rejectExactDomains: rejectExactDomains, rejectDomainSuffixes: rejectDomainSuffixes, rejectDomainKeywords: rejectDomainKeywords)
        return policy.withValidDigestRevision().revision
    }

    func withValidDigestRevision() -> Self {
        var copy = self
        if let data = try? SplitRuleIndex.encode(self) {
            copy.revision = data[8..<40].map { String(format: "%02x", $0) }.joined()
        } else { copy.revision = Self.defaultRevision }
        return copy
    }
}

struct SplitRuleLogEntry: Codable, Identifiable, Equatable, Sendable {
    let id: UInt64
    var timestamp: TimeInterval
    let proto: String
    let host: String
    let port: UInt16
    let resolvedIP: String
    let action: RuleAction
    let ruleDetail: String
    var rxBytes: UInt64
    var txBytes: UInt64
    let note: String

    var displayTarget: String {
        port > 0 ? "\(host):\(port)" : host
    }
}

struct SplitRuleLogSnapshot: Codable, Equatable, Sendable {
    let entries: [SplitRuleLogEntry]
    let proxyCount: Int
    let directCount: Int
    let rejectCount: Int
    let totalCount: Int

    static let empty = SplitRuleLogSnapshot(entries: [], proxyCount: 0, directCount: 0, rejectCount: 0, totalCount: 0)
}

/// Cross-process App Group backing store for split-routing logs & config-change detection.
/// Works reliably even in self-signed environments where `sendProviderMessage` IPC returns nil.
final class SplitRuleLogStore: @unchecked Sendable {
    static let shared = SplitRuleLogStore()
    private let lock = NSLock()
    private static let writeOptions: Data.WritingOptions = [.atomic, .completeFileProtectionUntilFirstUserAuthentication]

    private func directory() throws -> URL {
        let dir = try WARPConfiguration.container().appendingPathComponent("split-rules", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    func saveSnapshot(_ snapshot: SplitRuleLogSnapshot) {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("split-logs.json"),
              let data = try? JSONEncoder().encode(snapshot) else { return }
        try? data.write(to: url, options: Self.writeOptions)
    }

    func loadSnapshot() -> SplitRuleLogSnapshot {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("split-logs.json"),
              let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode(SplitRuleLogSnapshot.self, from: data) else {
            return .empty
        }
        return decoded
    }

    /// Writes a unique clear token and removes the persisted snapshot so PacketTunnel clears its ring buffer too.
    func markCleared() {
        lock.lock(); defer { lock.unlock() }
        guard let dir = try? directory() else { return }
        let token = Data(UUID().uuidString.utf8)
        try? token.write(to: dir.appendingPathComponent("split-logs-clear.token"), options: Self.writeOptions)
        try? FileManager.default.removeItem(at: dir.appendingPathComponent("split-logs.json"))
    }

    func readClearToken() -> String? {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("split-logs-clear.token"),
              let data = try? Data(contentsOf: url) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    /// Called by SplitRuleLogView while visible so PacketTunnel flushes at 1.5s cadence (otherwise 15s).
    func touchViewerHeartbeat() {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("split-logs-active.ts") else { return }
        let payload = Data(String(Int(Date().timeIntervalSince1970)).utf8)
        try? payload.write(to: url, options: Self.writeOptions)
    }

    func isViewerActive(within seconds: TimeInterval = 6) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("split-logs-active.ts"),
              let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let mod = attrs[.modificationDate] as? Date else { return false }
        return Date().timeIntervalSince(mod) <= seconds
    }

    func compiledModDate() -> Date? {
        guard let url = try? directory().appendingPathComponent(SplitRuleIndex.filename),
              let attrs = try? FileManager.default.attributesOfItem(atPath: url.path) else { return nil }
        return attrs[.modificationDate] as? Date
    }

    func settingsModDate() -> Date? {
        guard let url = try? WARPConfiguration.container().appendingPathComponent("settings.json"),
              let attrs = try? FileManager.default.attributesOfItem(atPath: url.path) else { return nil }
        return attrs[.modificationDate] as? Date
    }
}

final class SplitRuleStore: @unchecked Sendable {
    static let shared = SplitRuleStore()
    private let home: URL?
    init(home: URL? = nil) { self.home = home }
    private func indexURL() throws -> URL {
        try (home ?? WARPConfiguration.container().appendingPathComponent("split-rules", isDirectory: true)).appendingPathComponent(SplitRuleIndex.filename)
    }
    func loadIndex() throws -> SplitRuleIndex { try SplitRuleIndex(url: indexURL()) }
    func currentRevision() throws -> String { try SplitRuleIndex.currentRevision(at: indexURL()) }
    private let lock = NSLock()

    private func directory() throws -> URL {
        let dir = try indexURL().deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    func loadConfig() -> SplitRuleConfig {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("config.json"),
              let data = try? Data(contentsOf: url),
              var config = try? JSONDecoder().decode(SplitRuleConfig.self, from: data) else {
            let fresh = SplitRuleConfig.default()
            if let url = try? directory().appendingPathComponent("config.json"),
               let encoded = try? JSONEncoder().encode(fresh) {
                try? encoded.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            }
            return fresh
        }

        // One-time gentle upgrade migration: seed missing built-in presets & switch legacy GeoIP2-CN URL to jsDelivr mirror
        // without deleting any user-added subscriptions. Never re-adds presets if the user deletes them later.
        let previousSeedVersion = config.presetSeedVersion ?? 0
        if previousSeedVersion < SplitRuleConfig.currentPresetSeedVersion {
            for i in config.subscriptions.indices {
                if config.subscriptions[i].id == RuleSubscription.builtInGeoIPCNID
                    && config.subscriptions[i].url == RuleSubscription.legacyGeoIPCNURL {
                    config.subscriptions[i].url = RuleSubscription.mirrorGeoIPCNURL
                }
            }
            if previousSeedVersion < 2 {
                let existingIDs = Set(config.subscriptions.map(\.id))
                let existingURLs = Set(config.subscriptions.map { $0.url.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() })
                let missing = RuleSubscription.defaultPresets().filter { preset in
                    !existingIDs.contains(preset.id) && !existingURLs.contains(preset.url.lowercased())
                }
                if !missing.isEmpty {
                    if let geoIdx = config.subscriptions.firstIndex(where: { $0.id == RuleSubscription.builtInGeoIPCNID }) {
                        config.subscriptions.insert(contentsOf: missing, at: geoIdx)
                    } else {
                        config.subscriptions.append(contentsOf: missing)
                    }
                }
            } else if previousSeedVersion == 2 {
                // Gently swap default v2.0.24 order (WeChat before CN Direct) if both presets are still present
                if let weChatIdx = config.subscriptions.firstIndex(where: { $0.id == RuleSubscription.presetWeChatID }),
                   let cnDirectIdx = config.subscriptions.firstIndex(where: { $0.id == RuleSubscription.presetCNDirectDomainID }),
                   weChatIdx < cnDirectIdx {
                    config.subscriptions.swapAt(weChatIdx, cnDirectIdx)
                }
            }
            config.presetSeedVersion = SplitRuleConfig.currentPresetSeedVersion
            if let encoded = try? JSONEncoder().encode(config) {
                try? encoded.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            }
        }
        return config
    }

    func saveConfig(_ config: SplitRuleConfig) { try? saveConfigChecked(config) }
    func saveConfigChecked(_ config: SplitRuleConfig) throws {
        lock.lock(); defer { lock.unlock() }
        try JSONEncoder().encode(config).write(to: directory().appendingPathComponent("config.json"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
    func loadParsed(id: UUID) -> ParsedRuleSet? { try? parsedChecked(id: id) }
    private func parsedChecked(id: UUID) throws -> ParsedRuleSet? {
        let url = try directory().appendingPathComponent("sub-\(id.uuidString).json")
        do {
            let data = try Data(contentsOf: url, options: .alwaysMapped)
            guard data.count <= SplitRuleIndex.maxBytes else { throw SplitRuleIndex.Failure.budget }
            return try JSONDecoder().decode(ParsedRuleSet.self, from: data)
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile { return nil }
    }
    func saveParsed(_ parsed: ParsedRuleSet, id: UUID) { try? saveParsedChecked(parsed, id: id) }
    func saveParsedChecked(_ parsed: ParsedRuleSet, id: UUID) throws {
        guard parsed.totalCount <= SplitRuleIndex.maxRules else { throw SplitRuleIndex.Failure.budget }
        let data = try JSONEncoder().encode(parsed)
        guard data.count <= SplitRuleIndex.maxBytes else { throw SplitRuleIndex.Failure.budget }
        lock.lock(); defer { lock.unlock() }
        try data.write(to: directory().appendingPathComponent("sub-\(id.uuidString).json"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    func removeParsed(id: UUID) {
        lock.lock(); defer { lock.unlock() }
        if let url = try? directory().appendingPathComponent("sub-\(id.uuidString).json") {
            try? FileManager.default.removeItem(at: url)
        }
    }

    @discardableResult
    func compileAndSave(config: SplitRuleConfig) -> CompiledPacketFilter {
        (try? compileAndPublish(config: config)) ?? loadCompiled() ?? .globalPassThrough()
    }

    @discardableResult
    func compileAndPublish(config: SplitRuleConfig) throws -> CompiledPacketFilter {
        lock.lock(); defer { lock.unlock() }
        let enabled = config.subscriptions.filter(\.enabled)
        guard enabled.count <= SplitRuleIndex.maxGroups else { throw SplitRuleIndex.Failure.budget }
        var intervals = Array(repeating: [(UInt32, UInt32)](), count: 3), claimed: [(UInt32, UInt32)] = []
        var groups: [SplitDomainGroup] = [], names: [String?] = [nil, nil, nil], records = 0, keywords = 0, sourceBytes = 0
        for sub in enabled {
            let slot = sub.action == .direct ? 0 : sub.action == .proxy ? 1 : 2
            let parsed = try parsedChecked(id: sub.id)
            if parsed == nil, sub.totalRuleCount > 0 { throw SplitRuleIndex.Failure.invalid }
            let ips = parsed?.ipv4CIDRs ?? (sub.isBuiltIn ? CNExcludedRoutes.cnCIDRs.compactMap { IPv4CIDR(cidrString: "\($0.0)/\($0.1)") } : [])
            records += ips.count + (parsed?.domainCount ?? 0); keywords += parsed?.domainKeywords.count ?? 0
            guard records <= SplitRuleIndex.maxRules, keywords <= SplitRuleIndex.maxKeywords, ips.allSatisfy({ $0.prefix <= 32 }) else { throw SplitRuleIndex.Failure.budget }
            if let parsed {
                sourceBytes += parsed.exactDomains.reduce(0) { $0 + $1.utf8.count + 4 }
                    + parsed.domainSuffixes.reduce(0) { $0 + $1.utf8.count + 4 }
                    + parsed.domainKeywords.reduce(0) { $0 + $1.utf8.count + 4 }
                guard sourceBytes <= SplitRuleIndex.maxBytes else { throw SplitRuleIndex.Failure.budget }
            }
            let effective = IPv4CIDR.subtract(IPv4CIDR.normalizedIntervals(from: ips), removing: claimed)
            intervals[slot].append(contentsOf: effective)
            claimed = IPv4CIDR.mergeIntervals(claimed + effective)
            if names[slot] == nil { names[slot] = sub.name }
            if let p = parsed, p.domainCount > 0 {
                groups.append(SplitDomainGroup(action: sub.action, exact: p.exactDomains, suffix: p.domainSuffixes, keyword: p.domainKeywords))
            }
        }
        var compiled = CompiledPacketFilter.make(finalAction: config.finalAction, ips: intervals.map { IPv4CIDR.compactIntervals($0, maxCount: .max) }, groups: groups, names: names, revision: "")
        let data = try SplitRuleIndex.encode(compiled)
        let validated = try SplitRuleIndex(data: data)
        if config.finalAction == .direct {
            guard !validated.hasProtectedDomainRules,
                  compiled.proxyIPv4.count + compiled.rejectIPv4.count <= TunnelNetworkSettings.routeBudget - 2 else {
                throw WARPError.message("直连兜底无法安全表达此规则集；请减少受保护的 IP 路由或改用代理兜底。")
            }
        }
        compiled.revision = validated.revision
        try data.write(to: directory().appendingPathComponent(SplitRuleIndex.filename), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        return compiled
    }

    func loadCompiled() -> CompiledPacketFilter? { try? loadIndex().materialize() }
}

/// Native L3 packet filter with a read-only policy mapping and bounded diagnostic caches.
final class L3PacketFilterRuntime: @unchecked Sendable {
    enum Decision {
        case allow
        case drop
        case localReply(Data, Int32)
        case directDNS(qname: String, originalPacket: Data, ihl: Int)
        case directUDP(targetIP: UInt32, targetPort: UInt16, originalPacket: Data, ihl: Int)
    }


    private struct FlowKey: Hashable {
        let proto: UInt8
        let ip: UInt32
        let port: UInt16
    }

    private struct LogState {
        var nextSeqID: UInt64 = 1
        var logVersion: UInt64 = 0
        var logEntries: [SplitRuleLogEntry] = []
        var proxyCount = 0
        var directCount = 0
        var rejectCount = 0
        var ipToDomain: [UInt32: String] = [:]
        var dnsCacheOrder: [UInt32] = []
        var activeFlows: [FlowKey: UInt64] = [:]
        var flowBytes: [UInt64: (rx: UInt64, tx: UInt64)] = [:]
        var recentDirectDNS: [String: TimeInterval] = [:]
        // Stable set of domestic IPs learned from in-tunnel traffic. Kernel excludedRoutes
        // consumes this bounded list; the full rule index stays in the data plane.
        var directIPSet: [UInt32] = []
        var directIPCandidateHits: [UInt32: Int] = [:]
        var directIPVersion: UInt64 = 0
    }

    let finalAction: RuleAction
    let isGlobalMode: Bool
    private let index: SplitRuleIndex?
    private let stateLock = OSAllocatedUnfairLock(initialState: LogState())
    private let maxLogEntries = 200
    private let maxDNSCache = 256
    private let maxDirectIPSet = 235
    private let directIPEvictHits = 3

    init(index: SplitRuleIndex, isGlobalMode: Bool = false) {
        self.index = index
        self.finalAction = index.finalAction
        self.isGlobalMode = isGlobalMode
    }

    /// Compatibility for small in-memory callers. Production split mode opens the file mapping.
    init(compiled: CompiledPacketFilter, isGlobalMode: Bool = false) {
        let loaded = isGlobalMode ? nil : (try? SplitRuleIndex(data: SplitRuleIndex.encode(compiled)))
        self.index = loaded
        self.finalAction = isGlobalMode ? .proxy : (loaded?.finalAction ?? .reject)
        self.isGlobalMode = isGlobalMode
    }
    func currentLogVersion() -> UInt64 { stateLock.withLock { $0.logVersion } }
    /// Snapshot of stable learned domestic /32s for kernel `excludedRoutes`.
    func currentDirectIPv4s() -> [IPv4CIDR] {
        stateLock.withLock { st in st.directIPSet.map { IPv4CIDR(network: $0, prefix: 32) } }
    }
    func directIPVersionValue() -> UInt64 { stateLock.withLock { $0.directIPVersion } }

    /// Adds learned domestic IPs to the stable set. Called with `stateLock` already held.
    /// Once full, a new IP must be observed `directIPEvictHits` times before it replaces
    /// the oldest entry; this removes the per-packet add/evict churn seen in earlier builds.
    private func learnDirectIPsLocked(_ ips: [UInt32], st: inout LogState) {
        guard !ips.isEmpty else { return }
        var changed = false
        for ip in ips {
            if st.directIPSet.contains(ip) { st.directIPCandidateHits.removeValue(forKey: ip); continue }
            if st.directIPSet.count < maxDirectIPSet {
                st.directIPSet.append(ip)
                changed = true
                continue
            }
            let hits = (st.directIPCandidateHits[ip] ?? 0) + 1
            if hits >= directIPEvictHits {
                st.directIPSet.removeFirst()
                st.directIPSet.append(ip)
                st.directIPCandidateHits.removeValue(forKey: ip)
                changed = true
            } else {
                st.directIPCandidateHits[ip] = hits
            }
        }
        if changed { st.directIPVersion &+= 1 }
    }

    /// Preserves existing routing logs, counters, and reverse DNS cache across hot rule reloads.
    func inheritState(from previous: L3PacketFilterRuntime) {
        let copied = previous.stateLock.withLock { $0 }
        stateLock.withLock { $0 = copied }
    }

    func snapshotLogs() -> SplitRuleLogSnapshot {
        stateLock.withLock { st in
            let entries: [SplitRuleLogEntry] = st.logEntries.reversed().map { entry in
                guard let bytes = st.flowBytes[entry.id] else { return entry }
                var copy = entry
                copy.rxBytes = bytes.rx
                copy.txBytes = bytes.tx
                return copy
            }
            return SplitRuleLogSnapshot(
                entries: entries,
                proxyCount: st.proxyCount,
                directCount: st.directCount,
                rejectCount: st.rejectCount,
                totalCount: st.proxyCount + st.directCount + st.rejectCount
            )
        }
    }

    func clearLogs() {
        stateLock.withLock { st in
            st.logEntries.removeAll(keepingCapacity: true)
            st.activeFlows.removeAll(keepingCapacity: true)
            st.flowBytes.removeAll(keepingCapacity: true)
            st.recentDirectDNS.removeAll(keepingCapacity: true)
            st.proxyCount = 0
            st.directCount = 0
            st.rejectCount = 0
            st.logVersion &+= 1
        }
    }

    func evaluateOutbound(_ packet: Data) -> Decision {
        guard packet.count >= 20 else { return .drop }
        if packet[0] >> 4 == 6 {
            guard packet.count >= 40 else { return .drop }
            if !isGlobalMode, packet[6] == 17, packet.count >= 60,
               packet[42] == 0, packet[43] == 53,
               let q = Self.extractDNSQueryName(packet: packet, dnsOffset: 48),
               let match = index?.domainMatch(q), match.action == .reject {
                recordLog(proto: "DNS", host: q, port: 53, resolvedIP: "", action: .reject, ruleDetail: match.kind, txDelta: UInt64(packet.count), note: "明文 DNS 已拦截 (IPv6)")
                if let reply = Self.buildIPv6NXDomainResponse(request: packet) { return .localReply(reply, AF_INET6) }
                return .drop
            }
            // No IPv6 CIDR index or direct DNS forwarder: never claim direct here.
            return finalAction == .reject ? .drop : .allow
        }
        let ihl = Int(packet[0] & 15) * 4
        guard packet[0] >> 4 == 4, ihl >= 20, packet.count >= ihl else { return .drop }
        let proto = packet[9], ip = (UInt32(packet[16]) << 24) | (UInt32(packet[17]) << 16) | (UInt32(packet[18]) << 8) | UInt32(packet[19])
        let whole = packet[6] & 0x3f == 0 && packet[7] == 0
        let port: UInt16 = whole && (proto == 6 || proto == 17) && packet.count >= ihl+4 ? UInt16(packet[ihl+2]) << 8 | UInt16(packet[ihl+3]) : 0
        let size = UInt64(packet.count)
        func log(_ action: RuleAction, _ detail: String, _ note: String) {
            recordFlowOutbound(protoNum: proto, dstIP: ip, dstPort: port, action: action, ruleDetail: detail, bytes: size, note: note)
        }
        if isGlobalMode { if proto == 6 || proto == 17 { log(.proxy,"GLOBAL","") }; return .allow }
        guard let index else { return .drop }
        if index.contains(ip, action: .reject) { log(.reject, "IP-CIDR", "已拦截"); return .drop }
        let explicitProxy = index.contains(ip, action: .proxy)
        if proto == 17, port == 53, packet.count >= ihl+20,
           let q = Self.extractDNSQueryName(packet: packet, dnsOffset: ihl+8), let match = index.domainMatch(q) {
            switch match.action {
            case .reject:
                recordLog(proto: "DNS", host: q, port: 53, resolvedIP: "", action: .reject, ruleDetail: match.kind, txDelta: size, note: "明文 DNS 已拦截")
                if let reply = Self.buildNXDomainResponse(request: packet, ihl: ihl) { return .localReply(reply, AF_INET) }
                return .drop
            case .direct where !explicitProxy && finalAction != .reject && !index.contains(0xDF050505, action: .reject) && !index.contains(0xDF050505, action: .proxy):
                return .directDNS(qname: q.lowercased(), originalPacket: packet, ihl: ihl)
            case .proxy where finalAction != .reject || explicitProxy:
                log(.proxy, match.kind, "仅此明文 DNS 查询经隧道"); return .allow
            default: break
            }
        }
        if explicitProxy { log(.proxy, "IP-CIDR", ""); return .allow }
        if finalAction == .reject { log(.reject,"FINAL", "已拦截"); return .drop }
        let direct = index.contains(ip, action: .direct)
        // 3.4b: any in-tunnel packet whose destination is an explicit direct IP is evidence
        // that this IP was not exempted by the kernel. Learn it for the next throttled
        // excludedRoutes refresh so subsequent TCP flows bypass the tunnel natively.
        if direct && !explicitProxy {
            stateLock.withLock { st in learnDirectIPsLocked([ip], st: &st) }
        }
        if proto == 17, port != 0, port != 53, whole, packet.count >= ihl+8, !index.hasProtectedDomainRules,
           direct || finalAction == .direct {
            log(.direct, direct ? "IP-CIDR" : "FINAL", "UDP 用户态直连")
            return .directUDP(targetIP: ip, targetPort: port, originalPacket: packet, ihl: ihl)
        }
        if proto == 6 || proto == 17 {
            log(.proxy, direct || finalAction == .direct ? "直连未由系统旁路" : "FINAL", "经隧道")
        }
        return .allow
    }

    /// Passively inspects inbound decrypted IPv4 packets with O(1) flow byte attribution.
    func observeInbound(_ packet: Data) {
        guard packet.count >= 20, (packet[0] >> 4) == 4 else { return }
        let ihl = Int(packet[0] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 4 else { return }
        let proto = packet[9]
        guard proto == 6 || proto == 17 else { return }
        let srcIP = (UInt32(packet[12]) << 24) | (UInt32(packet[13]) << 16) | (UInt32(packet[14]) << 8) | UInt32(packet[15])
        let srcPort = (UInt16(packet[ihl]) << 8) | UInt16(packet[ihl + 1])

        // DNS response snooping (UDP srcPort == 53)
        if proto == 17, srcPort == 53, packet.count >= ihl + 8 + 12 {
            if let (qname, ips) = Self.extractDNSResponseIPv4s(packet: packet, dnsOffset: ihl + 8), !ips.isEmpty {
                stateLock.withLock { st in for ip in ips { cacheDomain(qname, ip: ip, state: &st) } }
            }
            return
        }
        let key = FlowKey(proto: proto, ip: srcIP, port: srcPort)
        stateLock.withLock { st in
            if let id = st.activeFlows[key], var bytes = st.flowBytes[id] {
                bytes.rx &+= UInt64(packet.count); st.flowBytes[id] = bytes; st.logVersion &+= 1
            }
        }
    }

    private func cacheDomain(_ host: String, ip: UInt32, state st: inout LogState) {
        if st.ipToDomain[ip] == nil {
            st.dnsCacheOrder.append(ip)
            if st.dnsCacheOrder.count > maxDNSCache { let old = st.dnsCacheOrder.removeFirst(); st.ipToDomain.removeValue(forKey: old) }
        }
        st.ipToDomain[ip] = host
    }

    private func recordFlowOutbound(protoNum: UInt8, dstIP: UInt32, dstPort: UInt16, action: RuleAction, ruleDetail: String, bytes: UInt64, note: String) {
        let key = FlowKey(proto: protoNum, ip: dstIP, port: dstPort)
        stateLock.withLock { st in
            if let id = st.activeFlows[key], var b = st.flowBytes[id] {
                b.tx &+= bytes; st.flowBytes[id] = b; st.logVersion &+= 1; return
            }
            let ip = Self.ipString(dstIP), host = st.ipToDomain[dstIP] ?? ip
            let id = appendEntry(state: &st, proto: protoNum == 6 ? "TCP" : protoNum == 17 ? "UDP" : "IP", host: host, port: dstPort, ip: ip, action: action, detail: ruleDetail, bytes: bytes, note: note)
            if st.activeFlows.count >= 256 { st.activeFlows.removeAll(keepingCapacity: true) }
            st.activeFlows[key] = id; st.flowBytes[id] = (0, bytes)
        }
    }
    private func recordLog(proto: String, host: String, port: UInt16, resolvedIP: String, action: RuleAction, ruleDetail: String, txDelta: UInt64, note: String) {
        stateLock.withLock { st in _ = appendEntry(state: &st, proto: proto, host: host, port: port, ip: resolvedIP, action: action, detail: ruleDetail, bytes: txDelta, note: note) }
    }
    private func appendEntry(state st: inout LogState, proto: String, host: String, port: UInt16, ip: String, action: RuleAction, detail: String, bytes: UInt64, note: String) -> UInt64 {
        let id = st.nextSeqID; st.nextSeqID &+= 1
        st.logEntries.append(SplitRuleLogEntry(id: id, timestamp: Date().timeIntervalSince1970, proto: proto, host: host, port: port, resolvedIP: ip, action: action, ruleDetail: detail, rxBytes: 0, txBytes: bytes, note: note))
        if st.logEntries.count > maxLogEntries { let old = st.logEntries.removeFirst(); st.flowBytes.removeValue(forKey: old.id) }
        switch action { case .direct: st.directCount += 1; case .proxy: st.proxyCount += 1; case .reject: st.rejectCount += 1 }
        st.logVersion &+= 1; return id
    }
    private static func ipString(_ ip: UInt32) -> String { "\(ip >> 24).\((ip >> 16) & 255).\((ip >> 8) & 255).\(ip & 255)" }
    private static func word(_ p: Data, _ i: Int) -> Int { Int(p[i]) << 8 | Int(p[i+1]) }

    /// Accept a single complete, uncompressed question. Do not classify multi-question or
    /// ambiguous DNS as a match; the enclosing IP/FINAL policy remains authoritative.
    private static func question(_ p: Data, at d: Int) -> (host: String, end: Int)? {
        guard p.count >= d+12, word(p,d+4) == 1 else { return nil }
        var i = d+12, labels = [String]()
        while i < p.count, i-(d+12) <= 253 {
            let len = Int(p[i]); i += 1
            if len == 0 { return !labels.isEmpty && i+4 <= p.count ? (labels.joined(separator: ".").lowercased(), i+4) : nil }
            guard len <= 63, i+len <= p.count else { return nil }
            let bytes = p[i..<i+len]
            guard bytes.allSatisfy({ (33...126).contains($0) && $0 != 46 }) else { return nil }
            labels.append(String(decoding: bytes, as: UTF8.self)); i += len
        }; return nil
    }
    private static func findDNSQuestionEnd(packet: Data, dnsOffset: Int) -> Int? { question(packet,at:dnsOffset)?.end }
    private static func extractDNSQueryName(packet: Data, dnsOffset: Int) -> String? {
        guard packet.count >= dnsOffset+12, packet[dnsOffset+2] & 0xf8 == 0 else { return nil }
        return question(packet, at: dnsOffset)?.host
    }
    private static func extractDNSResponseIPv4s(packet p: Data, dnsOffset d: Int) -> (String, [UInt32])? {
        guard p.count >= d+12, p[d+2] & 0x80 != 0, p[d+3] & 15 == 0, let q = question(p,at:d) else { return nil }
        let answers = word(p,d+6); guard (1...32).contains(answers) else { return nil }
        var i = q.end, ips = [UInt32]()
        for _ in 0..<answers {
            while true {
                guard i < p.count else { return nil }; let len = Int(p[i]); i += 1
                if len == 0 { break }; if len & 192 == 192 { i += 1; break }
                guard len <= 63, i+len <= p.count else { return nil }; i += len
            }
            guard i+10 <= p.count else { return nil }
            let type = word(p,i), klass = word(p,i+2), len = word(p,i+8); i += 10
            guard i+len <= p.count else { return nil }
            if type == 1, klass == 1, len == 4 { ips.append(p[i..<i+4].reduce(UInt32(0)) { ($0<<8) | UInt32($1) }) }; i += len
        }; return (q.host, ips)
    }
    private static func buildNXDomainResponse(request: Data, ihl: Int) -> Data? {
        let d = ihl+8
        guard let end = findDNSQuestionEnd(packet: request,dnsOffset:d) else { return nil }
        var dns = Data(request[d..<end]); dns[2] = 0x80 | (dns[2] & 1); dns[3] = 0x83
        for i in 6..<12 { dns[i] = 0 }
        return wrapIPv4UDPResponse(request: request, ihl: ihl, udpPayload: dns)
    }
    /// An A record is diagnostic only, never evidence that a shared IP may bypass the tunnel.
    func recordDirectDNSAnswer(qname: String, dnsPayload: Data) {
        guard let (name, ips) = Self.extractDNSResponseIPv4s(packet: dnsPayload, dnsOffset: 0), name == qname.lowercased() else { return }
        let now = Date().timeIntervalSince1970
        let shouldLog = stateLock.withLock { st -> Bool in
            for ip in ips { cacheDomain(name, ip: ip, state: &st) }
            if let last = st.recentDirectDNS[name], now-last < 15 { return false }
            if st.recentDirectDNS.count >= 128 { st.recentDirectDNS.removeAll(keepingCapacity: true) }
            st.recentDirectDNS[name] = now; return true
        }
        if shouldLog { recordLog(proto: "DNS", host: name, port: 53, resolvedIP: ips.first.map(Self.ipString) ?? "", action: .direct, ruleDetail: "DOMAIN", txDelta: 0, note: "仅此 DNS 查询直连") }
    }

    /// Wraps a raw UDP payload (received from a user-space UDP NAT session) back into a valid
    /// IPv4 + UDP reply packet addressed to the original flow source. Generalized from the
    /// domestic-DNS forwarder: swaps src/dst IP + ports and recomputes the IPv4 header checksum.
    static func wrapIPv4UDPResponse(request: Data, ihl: Int, udpPayload: Data) -> Data? {
        let totalCount = ihl + 8 + udpPayload.count
        guard request.count >= ihl + 8, totalCount <= Int(UInt16.max) else { return nil }
        var reply = Data(capacity: totalCount)
        reply.append(request.prefix(ihl + 8))
        reply.append(udpPayload)

        let totalLen = UInt16(totalCount)
        reply[2] = UInt8(totalLen >> 8)
        reply[3] = UInt8(totalLen & 0xFF)

        for i in 0..<4 {
            let tmp = reply[12 + i]
            reply[12 + i] = reply[16 + i]
            reply[16 + i] = tmp
        }
        reply[8] = 64
        reply[10] = 0
        reply[11] = 0
        var sum: UInt32 = 0
        var i = 0
        while i < ihl {
            sum += (UInt32(reply[i]) << 8) | UInt32(reply[i + 1])
            i += 2
        }
        while (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let csum = ~UInt16(sum & 0xFFFF)
        reply[10] = UInt8(csum >> 8)
        reply[11] = UInt8(csum & 0xFF)

        let s0 = reply[ihl]; let s1 = reply[ihl + 1]
        reply[ihl] = reply[ihl + 2]; reply[ihl + 1] = reply[ihl + 3]
        reply[ihl + 2] = s0; reply[ihl + 3] = s1
        let udpLen = UInt16(8 + udpPayload.count)
        reply[ihl + 4] = UInt8(udpLen >> 8)
        reply[ihl + 5] = UInt8(udpLen & 0xFF)
        reply[ihl + 6] = 0
        reply[ihl + 7] = 0
        return reply
    }

    /// Wraps a raw DNS response payload (received from 223.5.5.5:53) back into a valid IPv4 + UDP reply packet.
    static func wrapIPv4DNSResponse(request: Data, ihl: Int, dnsPayload: Data) -> Data? {
        let totalCount = ihl + 8 + dnsPayload.count
        guard request.count >= ihl + 8, totalCount <= Int(UInt16.max) else { return nil }
        var reply = Data(capacity: totalCount)
        reply.append(request.prefix(ihl + 8))
        reply.append(dnsPayload)

        let totalLen = UInt16(totalCount)
        reply[2] = UInt8(totalLen >> 8)
        reply[3] = UInt8(totalLen & 0xFF)

        for i in 0..<4 {
            let tmp = reply[12 + i]
            reply[12 + i] = reply[16 + i]
            reply[16 + i] = tmp
        }
        reply[8] = 64
        reply[10] = 0
        reply[11] = 0
        var sum: UInt32 = 0
        var i = 0
        while i < ihl {
            sum += (UInt32(reply[i]) << 8) | UInt32(reply[i + 1])
            i += 2
        }
        while (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let csum = ~UInt16(sum & 0xFFFF)
        reply[10] = UInt8(csum >> 8)
        reply[11] = UInt8(csum & 0xFF)

        let s0 = reply[ihl]; let s1 = reply[ihl + 1]
        reply[ihl] = reply[ihl + 2]; reply[ihl + 1] = reply[ihl + 3]
        reply[ihl + 2] = s0; reply[ihl + 3] = s1
        let udpLen = UInt16(8 + dnsPayload.count)
        reply[ihl + 4] = UInt8(udpLen >> 8)
        reply[ihl + 5] = UInt8(udpLen & 0xFF)
        reply[ihl + 6] = 0
        reply[ihl + 7] = 0
        return reply
    }

    /// Builds a valid IPv6 + UDP NXDOMAIN reply with mandatory RFC 8200 IPv6 UDP pseudo-header checksum.
    private static func buildIPv6NXDomainResponse(request: Data) -> Data? {
        let dnsOffset = 48
        guard let questionEnd = findDNSQuestionEnd(packet: request, dnsOffset: dnsOffset),
              questionEnd <= Int(UInt16.max) else { return nil }
        var reply = Data(request.prefix(questionEnd))
        let payloadLen = UInt16(reply.count - 40)
        reply[4] = UInt8(payloadLen >> 8)
        reply[5] = UInt8(payloadLen & 0xFF)
        reply[7] = 64

        for i in 0..<16 {
            let tmp = reply[8 + i]
            reply[8 + i] = reply[24 + i]
            reply[24 + i] = tmp
        }

        let s0 = reply[40]; let s1 = reply[41]
        reply[40] = reply[42]; reply[41] = reply[43]
        reply[42] = s0; reply[43] = s1
        reply[44] = UInt8(payloadLen >> 8)
        reply[45] = UInt8(payloadLen & 0xFF)
        reply[46] = 0
        reply[47] = 0

        let rd = reply[dnsOffset + 2] & 0x01
        reply[dnsOffset + 2] = 0x80 | rd
        reply[dnsOffset + 3] = 0x83
        for j in 6..<12 { reply[dnsOffset + j] = 0 }

        var sum: UInt32 = 0
        var i = 8
        while i < 40 {
            sum += (UInt32(reply[i]) << 8) | UInt32(reply[i + 1])
            i += 2
        }
        sum += UInt32(payloadLen)
        sum += 17
        i = 40
        while i + 1 < reply.count {
            sum += (UInt32(reply[i]) << 8) | UInt32(reply[i + 1])
            i += 2
        }
        if i < reply.count {
            sum += UInt32(reply[i]) << 8
        }
        while (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        var csum = ~UInt16(sum & 0xFFFF)
        if csum == 0 { csum = 0xFFFF }
        reply[46] = UInt8(csum >> 8)
        reply[47] = UInt8(csum & 0xFF)
        return reply
    }
}

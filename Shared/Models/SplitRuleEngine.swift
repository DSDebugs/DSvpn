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
        let parts = trimmed.split(separator: "/", maxSplits: 1)
        let ipPart = String(parts[0])
        let octets = ipPart.split(separator: ".")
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

    /// Converts CIDRs into sorted, non-overlapping, coalesced closed intervals `[start, end]`.
    static func normalizedIntervals(from cidrs: [IPv4CIDR]) -> [(UInt32, UInt32)] {
        let raw: [(UInt32, UInt32)] = cidrs.compactMap { c in
            guard c.prefix > 0 else { return nil } // Never accidentally swallow 0.0.0.0/0
            return (c.start, c.end)
        }
        return mergeIntervals(raw)
    }

    /// Merges overlapping or adjacent closed intervals `[start, end]`.
    static func mergeIntervals(_ raw: [(UInt32, UInt32)]) -> [(UInt32, UInt32)] {
        guard !raw.isEmpty else { return [] }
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

    /// Merges overlapping/adjacent IPv4 ranges and optionally aggregates tiny gaps to stay within iOS route limits.
    static func compact(_ cidrs: [IPv4CIDR], maxCount: Int) -> [IPv4CIDR] {
        compactIntervals(normalizedIntervals(from: cidrs), maxCount: maxCount)
    }

    static func compactIntervals(_ intervals: [(UInt32, UInt32)], maxCount: Int) -> [IPv4CIDR] {
        var merged = mergeIntervals(intervals)
        guard !merged.isEmpty else { return [] }

        // Convert merged intervals into exact minimal CIDRs
        var exact = intervalsToCIDRs(merged)
        if exact.count <= maxCount { return exact }

        // If count exceeds iOS route budget, progressively merge tiny gaps (up to /20 gap max to avoid foreign IP overlap)
        var maxGap: UInt32 = 256
        while exact.count > maxCount && maxGap <= 8_192 {
            var relaxed: [(UInt32, UInt32)] = []
            relaxed.reserveCapacity(merged.count)
            for (s, e) in merged {
                if let last = relaxed.last, s > last.1 {
                    let gap = UInt64(s) - UInt64(last.1) - 1
                    // Do not bridge across major /8 boundaries to preserve accuracy
                    if gap <= UInt64(maxGap) && (last.1 >> 24) == (s >> 24) {
                        relaxed[relaxed.count - 1].1 = max(last.1, e)
                        continue
                    }
                }
                relaxed.append((s, e))
            }
            merged = relaxed
            exact = intervalsToCIDRs(merged)
            maxGap <<= 2
        }
        if exact.count > maxCount {
            // Keep largest blocks first if still above cap
            return Array(exact.sorted { $0.prefix < $1.prefix }.prefix(maxCount))
        }
        return exact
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

    let revision: String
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
        var hasher = SHA256()
        hasher.update(data: Data("v2|\(finalAction.rawValue)|".utf8))
        func feedCIDRs(_ tag: String, _ list: [IPv4CIDR]) {
            hasher.update(data: Data(tag.utf8))
            for c in list {
                var n = c.network.bigEndian
                withUnsafeBytes(of: &n) { hasher.update(bufferPointer: $0) }
                var p = c.prefix
                withUnsafeBytes(of: &p) { hasher.update(bufferPointer: $0) }
            }
        }
        func feedStrings(_ tag: String, _ list: [String]) {
            hasher.update(data: Data(tag.utf8))
            for s in list.sorted() {
                hasher.update(data: Data(s.utf8))
                hasher.update(data: Data([0]))
            }
        }
        feedCIDRs("D:", directIPv4)
        feedCIDRs("P:", proxyIPv4)
        feedCIDRs("R:", rejectIPv4)
        feedStrings("E:", rejectExactDomains)
        feedStrings("S:", rejectDomainSuffixes)
        feedStrings("K:", rejectDomainKeywords)
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// Returns a copy guaranteed to have a valid 64-char hex digest revision (migrates legacy UUID revisions).
    func withValidDigestRevision() -> CompiledPacketFilter {
        if RoutingManifest.isDigest(revision) { return self }
        let digest = Self.computeRevision(
            finalAction: finalAction,
            directIPv4: directIPv4,
            proxyIPv4: proxyIPv4,
            rejectIPv4: rejectIPv4,
            rejectExactDomains: rejectExactDomains,
            rejectDomainSuffixes: rejectDomainSuffixes,
            rejectDomainKeywords: rejectDomainKeywords
        )
        return CompiledPacketFilter(
            revision: digest,
            finalAction: finalAction,
            directIPv4: directIPv4,
            proxyIPv4: proxyIPv4,
            rejectIPv4: rejectIPv4,
            rejectExactDomains: rejectExactDomains,
            rejectDomainSuffixes: rejectDomainSuffixes,
            rejectDomainKeywords: rejectDomainKeywords,
            directRuleName: directRuleName,
            proxyRuleName: proxyRuleName,
            rejectRuleName: rejectRuleName,
            directDomainSuffixes: directDomainSuffixes
        )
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
        guard let url = try? directory().appendingPathComponent("compiled.json"),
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
    private let lock = NSLock()

    private func directory() throws -> URL {
        let dir = try WARPConfiguration.container().appendingPathComponent("split-rules", isDirectory: true)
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

    func saveConfig(_ config: SplitRuleConfig) {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("config.json"),
              let data = try? JSONEncoder().encode(config) else { return }
        try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    func loadParsed(id: UUID) -> ParsedRuleSet? {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("sub-\(id.uuidString).json"),
              let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(ParsedRuleSet.self, from: data)
    }

    func saveParsed(_ parsed: ParsedRuleSet, id: UUID) {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("sub-\(id.uuidString).json"),
              let data = try? JSONEncoder().encode(parsed) else { return }
        try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    func removeParsed(id: UUID) {
        lock.lock(); defer { lock.unlock() }
        if let url = try? directory().appendingPathComponent("sub-\(id.uuidString).json") {
            try? FileManager.default.removeItem(at: url)
        }
    }

    @discardableResult
    func compileAndSave(config: SplitRuleConfig) -> CompiledPacketFilter {
        var directIntervals: [(UInt32, UInt32)] = []
        var proxyIntervals: [(UInt32, UInt32)] = []
        var rejectIntervals: [(UInt32, UInt32)] = []
        var claimedIntervals: [(UInt32, UInt32)] = []
        var rejectExact = Set<String>()
        var rejectSuffix = Set<String>()
        var rejectKeyword = Set<String>()
        var directSuffix = Set<String>()
        var directRuleName: String?
        var proxyRuleName: String?
        var rejectRuleName: String?

        // Honor subscription list order: higher-priority subscriptions claim IP ranges first,
        // and lower-priority subscriptions have already-claimed ranges subtracted out.
        for sub in config.subscriptions where sub.enabled {
            let parsed = loadParsed(id: sub.id)
            let ips: [IPv4CIDR]
            if let parsed, !parsed.ipv4CIDRs.isEmpty {
                ips = parsed.ipv4CIDRs
            } else if sub.isBuiltIn {
                ips = CNExcludedRoutes.cnCIDRs.compactMap { IPv4CIDR(cidrString: "\($0.0)/\($0.1)") }
            } else {
                ips = []
            }

            switch sub.action {
            case .direct:
                if directRuleName == nil { directRuleName = sub.name }
            case .proxy:
                if proxyRuleName == nil { proxyRuleName = sub.name }
            case .reject:
                if rejectRuleName == nil { rejectRuleName = sub.name }
            }

            let subIntervals = IPv4CIDR.normalizedIntervals(from: ips)
            let effective = IPv4CIDR.subtract(subIntervals, removing: claimedIntervals)
            if !effective.isEmpty {
                switch sub.action {
                case .direct:
                    directIntervals.append(contentsOf: effective)
                case .proxy:
                    proxyIntervals.append(contentsOf: effective)
                case .reject:
                    rejectIntervals.append(contentsOf: effective)
                }
                claimedIntervals = IPv4CIDR.mergeIntervals(claimedIntervals + effective)
            }

            if let parsed {
                if sub.action == .reject {
                    rejectExact.formUnion(parsed.exactDomains)
                    rejectSuffix.formUnion(parsed.domainSuffixes)
                    rejectKeyword.formUnion(parsed.domainKeywords)
                } else if sub.action == .direct {
                    directSuffix.formUnion(parsed.exactDomains)
                    directSuffix.formUnion(parsed.domainSuffixes)
                }
            }
        }

        // Scheme A: keep the FULL direct rule set for data-plane exact matching. The data plane no longer
        // feeds these into kernel excludedRoutes (that now carries only a small dynamic direct-IP set),
        // so we no longer need to compact direct IPv4 down to the kernel budget. Proxy/reject stay compacted.
        let compactedDirect = IPv4CIDR.compactIntervals(directIntervals, maxCount: 100_000)
        let compactedProxy = IPv4CIDR.compactIntervals(proxyIntervals, maxCount: 800)
        let compactedReject = IPv4CIDR.compactIntervals(rejectIntervals, maxCount: 800)
        // Lossless parent-suffix pruning: removes redundant child subdomains already covered by a parent suffix
        // (typically shrinks 220k ad-block lists by 40-60% with 100% identical blocking coverage).
        let prunedSuffixSet = Self.pruneRedundantSuffixes(rejectSuffix)
        let prunedExact = rejectExact.filter { !Self.isCoveredBySuffixSet($0, suffixes: prunedSuffixSet) }
        let exactList = Array(prunedExact).sorted()
        let suffixList = Array(prunedSuffixSet).sorted()
        let keywordList = Array(rejectKeyword).sorted()
        let directSuffixList = Array(Self.pruneRedundantSuffixes(directSuffix)).sorted()

        let revision = CompiledPacketFilter.computeRevision(
            finalAction: config.finalAction,
            directIPv4: compactedDirect,
            proxyIPv4: compactedProxy,
            rejectIPv4: compactedReject,
            rejectExactDomains: exactList,
            rejectDomainSuffixes: suffixList,
            rejectDomainKeywords: keywordList
        )

        let compiled = CompiledPacketFilter(
            revision: revision,
            finalAction: config.finalAction,
            directIPv4: compactedDirect,
            proxyIPv4: compactedProxy,
            rejectIPv4: compactedReject,
            rejectExactDomains: exactList,
            rejectDomainSuffixes: suffixList,
            rejectDomainKeywords: keywordList,
            directRuleName: directRuleName,
            proxyRuleName: proxyRuleName,
            rejectRuleName: rejectRuleName,
            directDomainSuffixes: directSuffixList.isEmpty ? nil : directSuffixList
        )

        lock.lock()
        if let url = try? directory().appendingPathComponent("compiled.json"),
           let data = try? JSONEncoder().encode(compiled) {
            try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
        lock.unlock()
        return compiled
    }

    private static func pruneRedundantSuffixes(_ input: Set<String>) -> Set<String> {
        guard input.count > 1 else { return input }
        let sorted = input.sorted { $0.count < $1.count }
        var kept = Set<String>()
        kept.reserveCapacity(sorted.count)
        for domain in sorted {
            if !isCoveredBySuffixSet(domain, suffixes: kept) {
                kept.insert(domain)
            }
        }
        return kept
    }

    private static func isCoveredBySuffixSet(_ host: String, suffixes: Set<String>) -> Bool {
        if suffixes.contains(host) { return true }
        var idx = host.startIndex
        while let dot = host[idx...].firstIndex(of: ".") {
            let next = host.index(after: dot)
            if next < host.endIndex {
                if suffixes.contains(String(host[next...])) { return true }
            }
            idx = next
        }
        return false
    }

    func loadCompiled() -> CompiledPacketFilter? {
        lock.lock(); defer { lock.unlock() }
        return autoreleasepool {
            guard let url = try? directory().appendingPathComponent("compiled.json"),
                  let data = try? Data(contentsOf: url),
                  let decoded = try? JSONDecoder().decode(CompiledPacketFilter.self, from: data) else {
                return nil
            }
            return decoded.withValidDigestRevision()
        }
    }
}

/// Lightweight, zero-Go runtime packet & DNS filter + fixed-capacity routing activity logger
/// used inside PacketTunnel's NativeL3Tunnel (< 80 KB total RAM).
final class L3PacketFilterRuntime: @unchecked Sendable {
    enum Decision {
        case allow
        case drop
        case localReply(Data, Int32)
        case directDNS(qname: String, originalPacket: Data, ihl: Int)
        case directUDP(targetIP: UInt32, targetPort: UInt16, originalPacket: Data, ihl: Int)
    }

    /// High-frequency China mainland primary domains resolved directly via domestic DNS (223.5.5.5)
    /// so domestic apps/CDNs receive true local ISP IPs instead of overseas Cloudflare PoP IPs.
    private static let builtInCNDirectSuffixes: Set<String> = [
        "qq.com", "weixin.com", "wechat.com", "gtimg.com", "qcloud.com", "myqcloud.com", "tencent.com", "tencent-cloud.net",
        "taobao.com", "tmall.com", "alipay.com", "alicdn.com", "aliyun.com", "aliyuncs.com", "alibaba.com", "1688.com",
        "amap.com", "autonavi.com", "ele.me", "youku.com", "ucweb.com", "dingtalk.com",
        "douyin.com", "douyincdn.com", "douyinpic.com", "douyinvod.com", "douyinstatic.com",
        "bytedance.com", "byteimg.com", "bytetos.com", "toutiao.com", "snssdk.com", "ixigua.com", "larkoffice.com", "volces.com", "volccdn.com",
        "baidu.com", "bdstatic.com", "bdimg.com", "bcebos.com",
        "jd.com", "360buyimg.com", "jcloudcs.com",
        "bilibili.com", "hdslb.com", "bilivideo.com", "biliapi.net", "acgvideo.com",
        "163.com", "126.com", "126.net", "netease.com", "ydstatic.com",
        "xiaohongshu.com", "xhscdn.com", "weibo.com", "weibocdn.com", "zhihu.com", "zhimg.com",
        "meituan.com", "meituan.net", "dianping.com", "dpfile.com",
        "kuaishou.com", "kwimgs.com", "yximgs.com", "pinduoduo.com", "yangkeduo.com", "pddpic.com",
        "iqiyi.com", "qiyi.com", "qy.net", "mgtv.com", "iq.com",
        "mi.com", "xiaomi.com", "miui.com", "huawei.com", "hicloud.com", "dbankcdn.com", "oppo.com", "heytap.com", "vivo.com",
        "didiglobal.com", "xiaojukeji.com", "ctrip.com", "trip.com",
        "cmbchina.com", "ccb.com", "boc.cn", "abchina.com", "unionpay.com",
        "csdn.net", "cnblogs.com", "gitee.com", "jianshu.com", "douban.com", "doubanio.com", "sohu.com", "sohucs.com", "sogou.com",
        "cdn-apple.com", "mzstatic.com", "aaplimg.com", "icloud-content.com",
        "deepseek.com", "minimax.chat", "ksyun.com", "qiniucdn.com", "upaiyun.com", "upyun.com",
        "chinanetcenter.com", "wswebpic.com", "wangsu.com", "cloudglb.com", "cdngslb.com",
        "kunlun.com", "kunluncan.com", "kunlunar.com", "kunlunca.com", "kunlungem.com", "kunlungr.com",
        "kunlunhuf.com", "kunlunle.com", "kunlunno.com", "kunlunpi.com", "kunlunra.com", "kunlunsa.com",
        "kunlunsc.com", "kunlunsl.com", "kunlunso.com", "kunlunta.com", "kunlunvi.com", "kunlunwe.com"
    ]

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
        // Scheme A: stable LRU set of learned domestic IPs that the tunnel kernel excludes on the
        // fly. Version bumps only on content change (add/evict), not on LRU re-touch, so a settled
        // set stops triggering `setTunnelNetworkSettings` churn.
        var directIPSet: [UInt32] = []
        var directIPCandidateHits: [UInt32: Int] = [:]  // repeat-sightings for a new IP while set is full
        var directIPVersion: UInt64 = 0
    }

    let finalAction: RuleAction
    let isGlobalMode: Bool
    private let directIntervals: [(UInt32, UInt32)]
    private let proxyIntervals: [(UInt32, UInt32)]
    private let rejectIntervals: [(UInt32, UInt32)]
    private let directDomainSuffixes: Set<String>
    private let rejectExact: Set<String>
    private let rejectSuffixes: Set<String>
    private let rejectKeywords: [String]
    private let hasDomainRejects: Bool
    private let directRuleName: String
    private let proxyRuleName: String
    private let rejectRuleName: String

    // Fixed-capacity in-memory ring buffer & O(1) hot-path flow counters (< 80 KB total)
    private let stateLock = OSAllocatedUnfairLock(initialState: LogState())
    private let maxLogEntries = 200
    private let maxDNSCache = 256
    private let maxDirectIPSet = 235
    private let directIPEvictHits = 3

    // Cloudflare IPv6 DNS (2606:4700:4700::1111 and ::1001) allowed in strict FINAL == .reject mode.
    private static let cfDNSv6Prefix: [UInt8] = [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]

    init(compiled: CompiledPacketFilter, isGlobalMode: Bool = false) {
        self.finalAction = compiled.finalAction
        self.isGlobalMode = isGlobalMode
        self.directIntervals = IPv4CIDR.normalizedIntervals(from: compiled.directIPv4)
        self.proxyIntervals = IPv4CIDR.normalizedIntervals(from: compiled.proxyIPv4)
        self.rejectIntervals = IPv4CIDR.normalizedIntervals(from: compiled.rejectIPv4)
        var directDoms = Self.builtInCNDirectSuffixes
        if let customDirect = compiled.directDomainSuffixes { directDoms.formUnion(customDirect) }
        self.directDomainSuffixes = directDoms
        self.rejectExact = Set(compiled.rejectExactDomains)
        self.rejectSuffixes = Set(compiled.rejectDomainSuffixes)
        self.rejectKeywords = compiled.rejectDomainKeywords
        self.hasDomainRejects = !rejectExact.isEmpty || !rejectSuffixes.isEmpty || !rejectKeywords.isEmpty
        self.directRuleName = compiled.directRuleName ?? "GeoIP2-CN 中国直连"
        self.proxyRuleName = compiled.proxyRuleName ?? "代理规则"
        self.rejectRuleName = compiled.rejectRuleName ?? "广告拦截"
    }

    func currentLogVersion() -> UInt64 {
        stateLock.withLock { $0.logVersion }
    }

    /// Scheme A: snapshot of learned domestic direct IPs for kernel `excludedRoutes` (LRU order, max 256).
    func currentDirectIPv4s() -> [IPv4CIDR] {
        stateLock.withLock { st in
            st.directIPSet.map { IPv4CIDR(network: $0, prefix: 32) }
        }
    }

    /// Scheme A: monotonically increasing version; bumps whenever `directIPSet` changes.
    func directIPVersionValue() -> UInt64 {
        stateLock.withLock { $0.directIPVersion }
    }

    /// Adds learned domestic IPs into a stable LRU set. Must be called while already holding `stateLock`
    /// (i.e. from inside a `stateLock.withLock` block) to avoid double-locking.
    /// While the set has free slots, new IPs are added immediately. Once full, a candidate must be
    /// seen `directIPEvictHits` times before it evicts the oldest entry — this stops the every-packet
    /// add/evict churn observed when the set saturated within 20s of tunnel start.
    private func learnDirectIPsLocked(_ ips: [UInt32], st: inout LogState) {
        guard !ips.isEmpty else { return }
        var changed = false
        for ip in ips {
            if st.directIPSet.contains(ip) { continue }
            if st.directIPSet.count < maxDirectIPSet {
                st.directIPSet.append(ip)
                changed = true
                continue
            }
            // Set full: require repeat sightings before evicting the oldest entry.
            let hits = (st.directIPCandidateHits[ip] ?? 0) + 1
            if hits >= directIPEvictHits {
                st.directIPCandidateHits.removeValue(forKey: ip)
                st.directIPSet.removeFirst()
                st.directIPSet.append(ip)
                changed = true
            } else {
                st.directIPCandidateHits[ip] = hits
            }
        }
        // Bound the candidate dictionary so long sessions cannot grow it without limit.
        if st.directIPCandidateHits.count > maxDirectIPSet * 2 {
            st.directIPCandidateHits.removeAll(keepingCapacity: true)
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
        guard packet.count >= 20 else { return .allow }
        let version = packet[0] >> 4
        if version == 6 {
            guard packet.count >= 40 else { return .allow }
            let nextHeader = packet[6]
            if !isGlobalMode, hasDomainRejects, nextHeader == 17, packet.count >= 40 + 8 + 12 {
                let dstPort = (UInt16(packet[42]) << 8) | UInt16(packet[43])
                if dstPort == 53,
                   let qname = Self.extractDNSQueryName(packet: packet, dnsOffset: 48),
                   let matchKind = matchedRejectedDomainKind(qname) {
                    recordLog(
                        proto: "DNS",
                        host: qname,
                        port: 0,
                        resolvedIP: "",
                        action: .reject,
                        ruleDetail: "\(matchKind) · \(rejectRuleName)",
                        txDelta: UInt64(packet.count),
                        note: "NXDOMAIN 已拦截 (IPv6)"
                    )
                    if let reply = Self.buildIPv6NXDomainResponse(request: packet) {
                        return .localReply(reply, AF_INET6)
                    }
                    return .drop
                }
            }
            guard !isGlobalMode, finalAction == .reject else { return .allow }
            let dstMatchesCF = packet[24..<38].elementsEqual(Self.cfDNSv6Prefix)
                && ((packet[38] == 0x11 && packet[39] == 0x11) || (packet[38] == 0x10 && packet[39] == 0x01))
            return dstMatchesCF ? .allow : .drop
        }
        guard version == 4 else { return .allow }
        let ihl = Int(packet[0] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl else { return .allow }
        let proto = packet[9]
        let dstIP = (UInt32(packet[16]) << 24) | (UInt32(packet[17]) << 16) | (UInt32(packet[18]) << 8) | UInt32(packet[19])

        let dstPort: UInt16
        if (proto == 6 || proto == 17), packet.count >= ihl + 4 {
            dstPort = (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])
        } else {
            dstPort = 0
        }

        // 1. Fast UDP port 53 DNS domain REJECT + domestic CN direct DNS routing
        if proto == 17, dstPort == 53, packet.count >= ihl + 8 + 12 {
            let dnsOffset = ihl + 8
            if !isGlobalMode, let qname = Self.extractDNSQueryName(packet: packet, dnsOffset: dnsOffset) {
                if hasDomainRejects, let matchKind = matchedRejectedDomainKind(qname) {
                    recordLog(
                        proto: "DNS",
                        host: qname,
                        port: 0,
                        resolvedIP: "",
                        action: .reject,
                        ruleDetail: "\(matchKind) · \(rejectRuleName)",
                        txDelta: UInt64(packet.count),
                        note: "NXDOMAIN 已拦截"
                    )
                    if let reply = Self.buildNXDomainResponse(request: packet, ihl: ihl) {
                        return .localReply(reply, AF_INET)
                    }
                    return .drop
                }
                if finalAction != .reject, matchesDirectCNDomain(qname) {
                    return .directDNS(qname: qname.lowercased(), originalPacket: packet, ihl: ihl)
                }
            }
            return .allow
        }

        // 2. Explicit IP-CIDR REJECT (O(log N) binary search)
        if !isGlobalMode, !rejectIntervals.isEmpty, Self.contains(dstIP, in: rejectIntervals) {
            recordFlowOutbound(
                protoNum: proto,
                dstIP: dstIP,
                dstPort: dstPort,
                action: .reject,
                ruleDetail: "IP-CIDR · \(rejectRuleName)",
                bytes: UInt64(packet.count),
                note: "已拦截"
            )
            return .drop
        }

        // 3. FINAL == .reject strict isolation mode
        if !isGlobalMode, finalAction == .reject {
            if dstIP == 0x01010101 || dstIP == 0x01000001 || (dstIP & 0xFFFF0000) == 0xA29F0000 {
                return .allow
            }
            if Self.contains(dstIP, in: proxyIntervals) {
                recordFlowOutbound(
                    protoNum: proto,
                    dstIP: dstIP,
                    dstPort: dstPort,
                    action: .proxy,
                    ruleDetail: "IP-CIDR · \(proxyRuleName)",
                    bytes: UInt64(packet.count),
                    note: ""
                )
                return .allow
            }
            recordFlowOutbound(
                protoNum: proto,
                dstIP: dstIP,
                dstPort: dstPort,
                action: .reject,
                ruleDetail: "FINAL · 拒绝兜底",
                bytes: UInt64(packet.count),
                note: "已拦截"
            )
            return .drop
        }

        // 3.4b. Scheme A fallback: learn any in-tunnel destination IP that matches the direct CIDR set.
        // These are domestic IPs that missed the coarse static CN fallback in the kernel excludedRoutes.
        // Learning them bumps directIPVersion, and the provider's next throttled excludedRoutes refresh
        // routes FUTURE connections to these IPs directly. UDP below is also NAT'd userspace (3.5);
        // TCP has no userspace NAT, so a fresh TCP flow tunnels once, learns, then later flows go direct.
        if !isGlobalMode, finalAction == .proxy, (proto == 6 || proto == 17),
           !directIntervals.isEmpty, Self.contains(dstIP, in: directIntervals) {
            stateLock.withLock { st in
                learnDirectIPsLocked([dstIP], st: &st)
            }
        }

        // 3.5. Scheme B (UDP): user-space NAT direct route for domestic non-DNS UDP
        // (QUIC/gaming/STUN) whose destination IP matches the direct CIDR set but was not
        // covered by the kernel excludedRoutes fallback. UDP has no connection handshake, so
        // setTunnelNetworkSettings arrives too late — NAT in userspace instead.
        if proto == 17, dstPort != 53, !isGlobalMode, finalAction == .proxy,
           !directIntervals.isEmpty, Self.contains(dstIP, in: directIntervals) {
            recordFlowOutbound(
                protoNum: proto,
                dstIP: dstIP,
                dstPort: dstPort,
                action: .direct,
                ruleDetail: "IP-CIDR · \(directRuleName)",
                bytes: UInt64(packet.count),
                note: "UDP 直连"
            )
            return .directUDP(targetIP: dstIP, targetPort: dstPort, originalPacket: packet, ihl: ihl)
        }

        // 4. Allowed TCP/UDP outbound flow through tunnel (PROXY)
        if proto == 6 || proto == 17 {
            let key = FlowKey(proto: proto, ip: dstIP, port: dstPort)
            let pktBytes = UInt64(packet.count)
            // Ultra-fast O(1) hot path for existing active flows: zero Date(), zero allocations, zero array scans!
            let hitFastPath: Bool = stateLock.withLock { st in
                guard let id = st.activeFlows[key] else { return false }
                var cur = st.flowBytes[id] ?? (0, 0)
                cur.tx &+= pktBytes
                st.flowBytes[id] = cur
                st.logVersion &+= 1
                return true
            }
            if hitFastPath { return .allow }

            let detail: String
            if isGlobalMode {
                detail = "GLOBAL · 全局代理"
            } else if !proxyIntervals.isEmpty, Self.contains(dstIP, in: proxyIntervals) {
                detail = "IP-CIDR · \(proxyRuleName)"
            } else {
                detail = "FINAL · 代理兜底"
            }
            recordFlowOutbound(
                protoNum: proto,
                dstIP: dstIP,
                dstPort: dstPort,
                action: .proxy,
                ruleDetail: detail,
                bytes: pktBytes,
                note: ""
            )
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
                let now = Date().timeIntervalSince1970
                var directIPToLog: UInt32?
                stateLock.withLock { st in
                    var firstDirectIP: UInt32?
                    var learnedDirectIPs: [UInt32] = []
                    for ip in ips {
                        if st.ipToDomain[ip] == nil {
                            st.dnsCacheOrder.append(ip)
                            if st.dnsCacheOrder.count > maxDNSCache {
                                let oldest = st.dnsCacheOrder.removeFirst()
                                st.ipToDomain.removeValue(forKey: oldest)
                            }
                        }
                        st.ipToDomain[ip] = qname
                        if !isGlobalMode, !directIntervals.isEmpty, Self.contains(ip, in: directIntervals) {
                            if firstDirectIP == nil { firstDirectIP = ip }
                            learnedDirectIPs.append(ip)
                        }
                    }
                    learnDirectIPsLocked(learnedDirectIPs, st: &st)
                    if let dIP = firstDirectIP {
                        if let prev = st.recentDirectDNS[qname], now - prev < 15 {
                            directIPToLog = nil
                        } else {
                            st.recentDirectDNS[qname] = now
                            if st.recentDirectDNS.count > 128 { st.recentDirectDNS.removeAll(keepingCapacity: true) }
                            directIPToLog = dIP
                        }
                    }
                }
                if let directIP = directIPToLog {
                    recordLog(
                        proto: "DNS",
                        host: qname,
                        port: 0,
                        resolvedIP: Self.ipString(directIP),
                        action: .direct,
                        ruleDetail: "IP-CIDR · \(directRuleName)",
                        txDelta: 0,
                        note: "内核直连"
                    )
                }
            }
            return
        }

        // Ultra-fast O(1) inbound rxBytes accumulation (zero array scan!)
        let key = FlowKey(proto: proto, ip: srcIP, port: srcPort)
        let pktBytes = UInt64(packet.count)
        stateLock.withLock { st in
            guard let entryID = st.activeFlows[key] else { return }
            var cur = st.flowBytes[entryID] ?? (0, 0)
            cur.rx &+= pktBytes
            st.flowBytes[entryID] = cur
            st.logVersion &+= 1
        }
    }

    private func recordFlowOutbound(protoNum: UInt8, dstIP: UInt32, dstPort: UInt16, action: RuleAction, ruleDetail: String, bytes: UInt64, note: String) {
        let key = FlowKey(proto: protoNum, ip: dstIP, port: dstPort)
        let now = Date().timeIntervalSince1970
        let ipStr = Self.ipString(dstIP)
        let protoName = protoNum == 6 ? "TCP" : "UDP"
        stateLock.withLock { st in
            if let existingID = st.activeFlows[key] {
                var cur = st.flowBytes[existingID] ?? (0, 0)
                cur.tx &+= bytes
                st.flowBytes[existingID] = cur
                st.logVersion &+= 1
                return
            }
            let host = st.ipToDomain[dstIP] ?? ipStr
            let id = appendEntryLocked(
                state: &st,
                proto: protoName,
                host: host,
                port: dstPort,
                resolvedIP: ipStr,
                action: action,
                ruleDetail: ruleDetail,
                txDelta: bytes,
                note: note,
                now: now
            )
            st.activeFlows[key] = id
            st.flowBytes[id] = (0, bytes)
            if st.activeFlows.count > 256 {
                st.activeFlows.removeAll(keepingCapacity: true)
                st.activeFlows[key] = id
            }
        }
    }

    private func recordLog(proto: String, host: String, port: UInt16, resolvedIP: String, action: RuleAction, ruleDetail: String, txDelta: UInt64, note: String) {
        let now = Date().timeIntervalSince1970
        stateLock.withLock { st in
            _ = appendEntryLocked(
                state: &st,
                proto: proto,
                host: host,
                port: port,
                resolvedIP: resolvedIP,
                action: action,
                ruleDetail: ruleDetail,
                txDelta: txDelta,
                note: note,
                now: now
            )
        }
    }

    private func appendEntryLocked(state st: inout LogState, proto: String, host: String, port: UInt16, resolvedIP: String, action: RuleAction, ruleDetail: String, txDelta: UInt64, note: String, now: TimeInterval) -> UInt64 {
        let id = st.nextSeqID
        st.nextSeqID &+= 1
        let entry = SplitRuleLogEntry(
            id: id,
            timestamp: now,
            proto: proto,
            host: host,
            port: port,
            resolvedIP: resolvedIP,
            action: action,
            ruleDetail: ruleDetail,
            rxBytes: 0,
            txBytes: txDelta,
            note: note
        )
        st.logEntries.append(entry)
        if st.logEntries.count > maxLogEntries {
            let removed = st.logEntries.removeFirst()
            st.flowBytes.removeValue(forKey: removed.id)
        }
        switch action {
        case .proxy: st.proxyCount += 1
        case .direct: st.directCount += 1
        case .reject: st.rejectCount += 1
        }
        st.logVersion &+= 1
        return id
    }

    private func matchedRejectedDomainKind(_ raw: String) -> String? {
        let host = raw.lowercased()
        if rejectExact.contains(host) { return "DOMAIN" }
        if !rejectSuffixes.isEmpty {
            if rejectSuffixes.contains(host) { return "DOMAIN-SUFFIX" }
            var idx = host.startIndex
            while let dot = host[idx...].firstIndex(of: ".") {
                let next = host.index(after: dot)
                if next < host.endIndex {
                    let suffix = String(host[next...])
                    if rejectSuffixes.contains(suffix) { return "DOMAIN-SUFFIX" }
                }
                idx = next
            }
        }
        if !rejectKeywords.isEmpty {
            for kw in rejectKeywords where host.contains(kw) { return "DOMAIN-KEYWORD" }
        }
        return nil
    }

    private static func ipString(_ ip: UInt32) -> String {
        "\((ip >> 24) & 0xFF).\((ip >> 16) & 0xFF).\((ip >> 8) & 0xFF).\(ip & 0xFF)"
    }

    /// O(log N) binary search over sorted non-overlapping closed IPv4 intervals `[start, end]`.
    @inline(__always)
    private static func contains(_ ip: UInt32, in intervals: [(UInt32, UInt32)]) -> Bool {
        var lo = 0
        var hi = intervals.count - 1
        while lo <= hi {
            let mid = (lo + hi) >> 1
            let iv = intervals[mid]
            if ip < iv.0 {
                hi = mid - 1
            } else if ip > iv.1 {
                lo = mid + 1
            } else {
                return true
            }
        }
        return false
    }

    private static func extractDNSQueryName(packet: Data, dnsOffset: Int) -> String? {
        guard packet.count >= dnsOffset + 12 else { return nil }
        let flags = (UInt16(packet[dnsOffset + 2]) << 8) | UInt16(packet[dnsOffset + 3])
        if (flags & 0x8000) != 0 { return nil }
        let qdCount = (UInt16(packet[dnsOffset + 4]) << 8) | UInt16(packet[dnsOffset + 5])
        if qdCount == 0 { return nil }

        var pos = dnsOffset + 12
        var labels: [String] = []
        var totalLen = 0
        while pos < packet.count {
            let len = Int(packet[pos])
            if len == 0 { break }
            if (len & 0xC0) != 0 || pos + 1 + len > packet.count { return nil }
            totalLen += len + 1
            if totalLen > 255 { return nil }
            let slice = packet[(pos + 1)..<(pos + 1 + len)]
            guard let label = String(bytes: slice, encoding: .ascii) else { return nil }
            labels.append(label)
            pos += 1 + len
        }
        return labels.isEmpty ? nil : labels.joined(separator: ".")
    }

    /// Parses QNAME and IPv4 A-record answers from a standard DNS response packet.
    private static func extractDNSResponseIPv4s(packet: Data, dnsOffset: Int) -> (String, [UInt32])? {
        guard packet.count >= dnsOffset + 12 else { return nil }
        let flags = (UInt16(packet[dnsOffset + 2]) << 8) | UInt16(packet[dnsOffset + 3])
        guard (flags & 0x8000) != 0, (flags & 0x000F) == 0 else { return nil }
        let qdCount = Int((UInt16(packet[dnsOffset + 4]) << 8) | UInt16(packet[dnsOffset + 5]))
        let anCount = Int((UInt16(packet[dnsOffset + 6]) << 8) | UInt16(packet[dnsOffset + 7]))
        guard qdCount >= 1, qdCount <= 8, anCount >= 1, anCount <= 32 else { return nil }

        var pos = dnsOffset + 12
        var labels: [String] = []
        var totalLen = 0
        while pos < packet.count {
            let len = Int(packet[pos])
            if len == 0 { pos += 1; break }
            if (len & 0xC0) != 0 || pos + 1 + len > packet.count { return nil }
            totalLen += len + 1
            if totalLen > 255 { return nil }
            guard let label = String(bytes: packet[(pos + 1)..<(pos + 1 + len)], encoding: .ascii) else { return nil }
            labels.append(label)
            pos += 1 + len
        }
        guard !labels.isEmpty, pos + 4 <= packet.count else { return nil }
        let qname = labels.joined(separator: ".").lowercased()
        pos += 4

        for _ in 1..<qdCount {
            guard let nextPos = skipDNSName(packet: packet, pos: pos), nextPos + 4 <= packet.count else { return nil }
            pos = nextPos + 4
        }

        var ips: [UInt32] = []
        for _ in 0..<anCount {
            guard let nameEnd = skipDNSName(packet: packet, pos: pos), nameEnd + 10 <= packet.count else { break }
            let rrType = (UInt16(packet[nameEnd]) << 8) | UInt16(packet[nameEnd + 1])
            let rrClass = (UInt16(packet[nameEnd + 2]) << 8) | UInt16(packet[nameEnd + 3])
            let rdLen = Int((UInt16(packet[nameEnd + 8]) << 8) | UInt16(packet[nameEnd + 9]))
            let rdataStart = nameEnd + 10
            guard rdataStart + rdLen <= packet.count else { break }
            if rrType == 1 && rrClass == 1 && rdLen == 4 {
                let ip = (UInt32(packet[rdataStart]) << 24)
                    | (UInt32(packet[rdataStart + 1]) << 16)
                    | (UInt32(packet[rdataStart + 2]) << 8)
                    | UInt32(packet[rdataStart + 3])
                ips.append(ip)
            }
            pos = rdataStart + rdLen
        }
        return ips.isEmpty ? nil : (qname, ips)
    }

    private static func skipDNSName(packet: Data, pos start: Int) -> Int? {
        var pos = start
        var steps = 0
        while pos < packet.count {
            steps += 1
            if steps > 128 { return nil }
            let len = Int(packet[pos])
            if len == 0 { return pos + 1 }
            if (len & 0xC0) == 0xC0 {
                return pos + 2 <= packet.count ? pos + 2 : nil
            }
            guard (len & 0xC0) == 0, pos + 1 + len <= packet.count else { return nil }
            pos += 1 + len
        }
        return nil
    }

    private static func findDNSQuestionEnd(packet: Data, dnsOffset: Int) -> Int? {
        guard packet.count >= dnsOffset + 12 else { return nil }
        let qdCount = Int((UInt16(packet[dnsOffset + 4]) << 8) | UInt16(packet[dnsOffset + 5]))
        guard qdCount > 0, qdCount <= 16 else { return nil }
        var pos = dnsOffset + 12
        for _ in 0..<qdCount {
            guard let nameEnd = skipDNSName(packet: packet, pos: pos), nameEnd + 4 <= packet.count else { return nil }
            pos = nameEnd + 4
        }
        return pos
    }

    private static func buildNXDomainResponse(request: Data, ihl: Int) -> Data? {
        let dnsOffset = ihl + 8
        guard let questionEnd = findDNSQuestionEnd(packet: request, dnsOffset: dnsOffset),
              questionEnd <= Int(UInt16.max) else { return nil }

        var reply = Data(request.prefix(questionEnd))

        let totalLen = UInt16(reply.count)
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
            let word = (UInt32(reply[i]) << 8) | UInt32(reply[i + 1])
            sum += word
            i += 2
        }
        while (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let csum = ~UInt16(sum & 0xFFFF)
        reply[10] = UInt8(csum >> 8)
        reply[11] = UInt8(csum & 0xFF)

        let s0 = reply[ihl]; let s1 = reply[ihl + 1]
        reply[ihl] = reply[ihl + 2]; reply[ihl + 1] = reply[ihl + 3]
        reply[ihl + 2] = s0; reply[ihl + 3] = s1
        let udpLen = UInt16(reply.count - ihl)
        reply[ihl + 4] = UInt8(udpLen >> 8)
        reply[ihl + 5] = UInt8(udpLen & 0xFF)
        reply[ihl + 6] = 0
        reply[ihl + 7] = 0

        let rd = reply[dnsOffset + 2] & 0x01
        reply[dnsOffset + 2] = 0x80 | rd
        reply[dnsOffset + 3] = 0x83
        for j in 6..<12 { reply[dnsOffset + j] = 0 }
        return reply
    }

    private func matchesDirectCNDomain(_ raw: String) -> Bool {
        let host = raw.lowercased()
        if host.hasSuffix(".cn") || host == "cn" { return true }
        if directDomainSuffixes.contains(host) { return true }
        var idx = host.startIndex
        while let dot = host[idx...].firstIndex(of: ".") {
            let next = host.index(after: dot)
            if next < host.endIndex {
                if directDomainSuffixes.contains(String(host[next...])) { return true }
            }
            idx = next
        }
        return false
    }

    /// Records a domestic DNS answer returned by 223.5.5.5:53 into reverse DNS cache and routing logs.
    func recordDirectDNSAnswer(qname: String, dnsPayload: Data) {
        let parsed = Self.extractDNSResponseIPv4s(packet: dnsPayload, dnsOffset: 0)
        let ips = parsed?.1 ?? []
        let now = Date().timeIntervalSince1970
        var shouldLog = false
        stateLock.withLock { st in
            for ip in ips {
                if st.ipToDomain[ip] == nil {
                    st.dnsCacheOrder.append(ip)
                    if st.dnsCacheOrder.count > maxDNSCache {
                        let oldest = st.dnsCacheOrder.removeFirst()
                        st.ipToDomain.removeValue(forKey: oldest)
                    }
                }
                st.ipToDomain[ip] = qname
            }
            // Scheme A: domestic DNS answers come from 223.5.5.5, so their A records are domestic by definition.
            learnDirectIPsLocked(ips, st: &st)
            if let prev = st.recentDirectDNS[qname], now - prev < 15 {
                shouldLog = false
            } else {
                st.recentDirectDNS[qname] = now
                if st.recentDirectDNS.count > 128 { st.recentDirectDNS.removeAll(keepingCapacity: true) }
                shouldLog = true
            }
        }
        if shouldLog {
            let ipStr = ips.first.map(Self.ipString) ?? ""
            recordLog(
                proto: "DNS",
                host: qname,
                port: 0,
                resolvedIP: ipStr,
                action: .direct,
                ruleDetail: "国内 DNS 直连 · \(directRuleName)",
                txDelta: 0,
                note: "内核直连"
            )
        }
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

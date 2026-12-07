import CryptoKit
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

        // If count exceeds iOS route budget, progressively merge smallest gaps (up to /16 gap max)
        var maxGap: UInt32 = 256
        while exact.count > maxCount && maxGap <= 65_536 {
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

    static let builtInGeoIPCNID = UUID(uuidString: "A54E2C11-7B22-4B39-A9D0-112233445566")!

    static func defaultGeoIPCN() -> RuleSubscription {
        RuleSubscription(
            id: builtInGeoIPCNID,
            name: "GeoIP2-CN 中国直连",
            url: "https://raw.githubusercontent.com/Hackl0us/GeoIP2-CN/release/CN-ip-cidr.txt",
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
    var subscriptions: [RuleSubscription]
    var finalAction: RuleAction

    static func `default`() -> SplitRuleConfig {
        SplitRuleConfig(
            subscriptions: [RuleSubscription.defaultGeoIPCN()],
            finalAction: .proxy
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
            rejectDomainKeywords: rejectDomainKeywords
        )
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
              let config = try? JSONDecoder().decode(SplitRuleConfig.self, from: data) else {
            return .default()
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

            if sub.action == .reject, let parsed {
                rejectExact.formUnion(parsed.exactDomains)
                rejectSuffix.formUnion(parsed.domainSuffixes)
                rejectKeyword.formUnion(parsed.domainKeywords)
            }
        }

        // Keep route count cleanly inside iOS NEIPv4Settings budget (~1200 routes max).
        let compactedDirect = IPv4CIDR.compactIntervals(directIntervals, maxCount: 1200)
        let compactedProxy = IPv4CIDR.compactIntervals(proxyIntervals, maxCount: 800)
        let compactedReject = IPv4CIDR.compactIntervals(rejectIntervals, maxCount: 800)
        let exactList = Array(rejectExact).sorted()
        let suffixList = Array(rejectSuffix).sorted()
        let keywordList = Array(rejectKeyword).sorted()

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
            rejectDomainKeywords: keywordList
        )

        lock.lock()
        if let url = try? directory().appendingPathComponent("compiled.json"),
           let data = try? JSONEncoder().encode(compiled) {
            try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
        lock.unlock()
        return compiled
    }

    func loadCompiled() -> CompiledPacketFilter? {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("compiled.json"),
              let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode(CompiledPacketFilter.self, from: data) else {
            return nil
        }
        return decoded.withValidDigestRevision()
    }
}

/// Lightweight, zero-Go runtime packet & DNS filter used inside PacketTunnel's NativeL3Tunnel.
final class L3PacketFilterRuntime: @unchecked Sendable {
    enum Decision {
        case allow
        case drop
        case localReply(Data)
    }

    let finalAction: RuleAction
    private let proxyIPv4: [IPv4CIDR]
    private let rejectIPv4: [IPv4CIDR]
    private let rejectExact: Set<String>
    private let rejectSuffixes: Set<String>
    private let rejectKeywords: [String]
    private let hasDomainRejects: Bool

    // Cloudflare IPv6 DNS (2606:4700:4700::1111 and ::1001) allowed in strict FINAL == .reject mode.
    private static let cfDNSv6Prefix: [UInt8] = [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]

    init(compiled: CompiledPacketFilter) {
        self.finalAction = compiled.finalAction
        self.proxyIPv4 = compiled.proxyIPv4
        self.rejectIPv4 = compiled.rejectIPv4
        self.rejectExact = Set(compiled.rejectExactDomains)
        self.rejectSuffixes = Set(compiled.rejectDomainSuffixes)
        self.rejectKeywords = compiled.rejectDomainKeywords
        self.hasDomainRejects = !rejectExact.isEmpty || !rejectSuffixes.isEmpty || !rejectKeywords.isEmpty
    }

    var needsInspection: Bool {
        hasDomainRejects || !rejectIPv4.isEmpty || finalAction == .reject
    }

    func evaluateOutbound(_ packet: Data) -> Decision {
        guard needsInspection, packet.count >= 20 else { return .allow }
        let version = packet[0] >> 4
        if version == 6 {
            // In strict FINAL == .reject mode, only allow Cloudflare IPv6 DNS; drop other unmatched IPv6 traffic.
            guard finalAction == .reject, packet.count >= 40 else { return .allow }
            let dstMatchesCF = packet[24..<38].elementsEqual(Self.cfDNSv6Prefix)
                && ((packet[38] == 0x11 && packet[39] == 0x11) || (packet[38] == 0x10 && packet[39] == 0x01))
            return dstMatchesCF ? .allow : .drop
        }
        guard version == 4 else { return .allow }
        let ihl = Int(packet[0] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl else { return .allow }
        let proto = packet[9]
        let dstIP = (UInt32(packet[16]) << 24) | (UInt32(packet[17]) << 16) | (UInt32(packet[18]) << 8) | UInt32(packet[19])

        // 1. Fast UDP port 53 DNS domain REJECT interception
        if proto == 17, hasDomainRejects, packet.count >= ihl + 8 + 12 {
            let dstPort = (UInt16(packet[ihl + 2]) << 8) | UInt16(packet[ihl + 3])
            if dstPort == 53 {
                let dnsOffset = ihl + 8
                if let qname = Self.extractDNSQueryName(packet: packet, dnsOffset: dnsOffset),
                   matchesRejectedDomain(qname) {
                    if let reply = Self.buildNXDomainResponse(request: packet, ihl: ihl) {
                        return .localReply(reply)
                    }
                    return .drop
                }
                // Always allow non-rejected DNS queries through tunnel
                return .allow
            }
        }

        // 2. Explicit IP-CIDR REJECT
        if !rejectIPv4.isEmpty && Self.matches(dstIP, in: rejectIPv4) {
            return .drop
        }

        // 3. FINAL == .reject strict isolation mode
        if finalAction == .reject {
            // Always allow Cloudflare DNS & WARP verification endpoints
            if dstIP == 0x01010101 || dstIP == 0x01000001 || (dstIP & 0xFFFF0000) == 0xA29F0000 {
                return .allow
            }
            if Self.matches(dstIP, in: proxyIPv4) {
                return .allow
            }
            return .drop
        }

        return .allow
    }

    private func matchesRejectedDomain(_ raw: String) -> Bool {
        let host = raw.lowercased()
        if rejectExact.contains(host) { return true }
        if !rejectSuffixes.isEmpty {
            if rejectSuffixes.contains(host) { return true }
            var idx = host.startIndex
            while let dot = host[idx...].firstIndex(of: ".") {
                let next = host.index(after: dot)
                if next < host.endIndex {
                    let suffix = String(host[next...])
                    if rejectSuffixes.contains(suffix) { return true }
                }
                idx = next
            }
        }
        if !rejectKeywords.isEmpty {
            for kw in rejectKeywords where host.contains(kw) { return true }
        }
        return false
    }

    private static func matches(_ ip: UInt32, in list: [IPv4CIDR]) -> Bool {
        for cidr in list where cidr.contains(ip) { return true }
        return false
    }

    private static func extractDNSQueryName(packet: Data, dnsOffset: Int) -> String? {
        guard packet.count >= dnsOffset + 12 else { return nil }
        // QR bit must be 0 (query) and QDCOUNT >= 1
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

    /// Finds the exact byte offset immediately after all DNS Question records so trailing EDNS0 OPT
    /// records in the Additional section can be cleanly truncated when zeroing ARCOUNT.
    private static func findDNSQuestionEnd(packet: Data, dnsOffset: Int) -> Int? {
        guard packet.count >= dnsOffset + 12 else { return nil }
        let qdCount = Int((UInt16(packet[dnsOffset + 4]) << 8) | UInt16(packet[dnsOffset + 5]))
        guard qdCount > 0, qdCount <= 16 else { return nil }
        var pos = dnsOffset + 12
        for _ in 0..<qdCount {
            var guardSteps = 0
            while pos < packet.count {
                guardSteps += 1
                if guardSteps > 128 { return nil }
                let len = Int(packet[pos])
                if len == 0 {
                    pos += 1
                    break
                }
                if (len & 0xC0) == 0xC0 {
                    guard pos + 2 <= packet.count else { return nil }
                    pos += 2
                    break
                }
                guard (len & 0xC0) == 0, pos + 1 + len <= packet.count else { return nil }
                pos += 1 + len
            }
            // Skip QTYPE (2 bytes) + QCLASS (2 bytes)
            guard pos + 4 <= packet.count else { return nil }
            pos += 4
        }
        return pos
    }

    private static func buildNXDomainResponse(request: Data, ihl: Int) -> Data? {
        let dnsOffset = ihl + 8
        guard let questionEnd = findDNSQuestionEnd(packet: request, dnsOffset: dnsOffset),
              questionEnd <= Int(UInt16.max) else { return nil }

        // Truncate strictly at end of Question section so no trailing EDNS0 OPT bytes remain.
        var reply = Data(request.prefix(questionEnd))

        // Update IPv4 Total Length
        let totalLen = UInt16(reply.count)
        reply[2] = UInt8(totalLen >> 8)
        reply[3] = UInt8(totalLen & 0xFF)

        // Swap IPv4 src (12..15) and dst (16..19)
        for i in 0..<4 {
            let tmp = reply[12 + i]
            reply[12 + i] = reply[16 + i]
            reply[16 + i] = tmp
        }
        reply[8] = 64 // TTL

        // Recompute IPv4 header checksum after updating length & addresses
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

        // Swap UDP srcPort and dstPort, update UDP length, zero IPv4 UDP checksum
        let s0 = reply[ihl]; let s1 = reply[ihl + 1]
        reply[ihl] = reply[ihl + 2]; reply[ihl + 1] = reply[ihl + 3]
        reply[ihl + 2] = s0; reply[ihl + 3] = s1
        let udpLen = UInt16(reply.count - ihl)
        reply[ihl + 4] = UInt8(udpLen >> 8)
        reply[ihl + 5] = UInt8(udpLen & 0xFF)
        reply[ihl + 6] = 0
        reply[ihl + 7] = 0

        // Set DNS header flags: QR=1, AA=0, TC=0, RD=copied, RA=1, RCODE=3 (NXDOMAIN)
        let rd = reply[dnsOffset + 2] & 0x01
        reply[dnsOffset + 2] = 0x80 | rd
        reply[dnsOffset + 3] = 0x83
        // Zero ANCOUNT, NSCOUNT, ARCOUNT
        for j in 6..<12 { reply[dnsOffset + j] = 0 }
        return reply
    }
}

import CryptoKit
import Foundation

/// Subscription order is policy: an earlier suffix can beat a later exact match.
struct SplitDomainGroup: Codable, Sendable {
    let action: RuleAction
    var outboundSlot: UInt8 = 0
    var fallbackPolicy: UInt8 = 0
    let exact: [String]
    let suffix: [String]
    let keyword: [String]

    init(action: RuleAction, outboundSlot: UInt8 = 0, fallbackPolicy: UInt8 = 0, exact: [String], suffix: [String], keyword: [String]) {
        self.action = action
        self.outboundSlot = outboundSlot
        self.fallbackPolicy = fallbackPolicy
        self.exact = exact
        self.suffix = suffix
        self.keyword = keyword
    }
}

/// One immutable file. Integers are little endian. Header = magic + raw SHA256(body).
/// Body = FINAL, 3 length-prefixed display names, 3 CIDR tables, then ordered groups.
/// Each domain table has N+1 relative offsets followed by a contiguous UTF8 blob.
/// Readers own the old mapping across atomic renames; never mutate published inodes.
final class SplitRuleIndex: @unchecked Sendable {
    static let filename = "policy-v2.idx"
    static let maxRules = 2_000_000
    static let maxGroups = 1024
    static let maxBytes = 64 * 1024 * 1024
    static let maxKeywords = 65_536
    private static let magic = Data("DSVPNR02".utf8)
    private static let actions: [RuleAction] = [.direct, .proxy, .reject]
    private static func slot(_ a: RuleAction) -> Int { a == .direct ? 0 : a == .proxy ? 1 : 2 }
    private struct Table { let count: Int; let offsets: Int; let blob: Int }
    private struct Group { let action: RuleAction; let outboundSlot: UInt8; let fallbackPolicy: UInt8; let tables: [Table] }
    private let bytes: Data
    let revision: String
    let finalAction: RuleAction
    let names: [String]
    private let ips: [(start: Int, count: Int)]
    private let groups: [Group]
    let hasProtectedDomainRules: Bool
    enum Failure: LocalizedError {
        case invalid, budget
        var errorDescription: String? { self == .invalid ? "分流索引损坏或版本不兼容。" : "规则超过索引容量或路由预算；保留原策略。" }
    }
    private static func hex<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 {
        bytes.map { String(format: "%02x", $0) }.joined()
    }
    static func currentRevision(at url: URL) throws -> String {
        let f = try FileHandle(forReadingFrom: url); defer { try? f.close() }
        guard let header = try f.read(upToCount: 40), header.count == 40, header.starts(with: magic) else { throw Failure.invalid }
        return hex(header.dropFirst(8))
    }
    convenience init(url: URL, verifyDigest: Bool = true) throws {
        try self.init(data: Data(contentsOf: url, options: .alwaysMapped), verifyDigest: verifyDigest)
    }
    private static func word(_ data: Data, _ i: Int) -> UInt32 {
        data.withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(fromByteOffset: i, as: UInt32.self)) }
    }
    init(data: Data, verifyDigest: Bool = true) throws {
        guard data.startIndex == 0, data.count >= 40, data.count <= Self.maxBytes, data.starts(with: Self.magic) else { throw Failure.invalid }
        if verifyDigest {
            var h = SHA256()
            data.withUnsafeBytes { h.update(bufferPointer: UnsafeRawBufferPointer(rebasing: $0[40...])) }
            let digest = h.finalize()
            guard data[8..<40].elementsEqual(digest) else { throw Failure.invalid }
            revision = Self.hex(digest)
        } else {
            revision = Self.hex(data[8..<40])
        }
        bytes = data
        var p = 40, records = 0, keywords = 0
        func take(_ n: Int) throws -> Int {
            guard n >= 0, n <= data.count - p else { throw Failure.invalid }
            defer { p += n }; return p
        }
        func u32() throws -> Int { Int(Self.word(data, try take(4))) }
        func action() throws -> RuleAction {
            let v = Int(data[try take(1)]); guard v < 3 else { throw Failure.invalid }; return Self.actions[v]
        }
        func count() throws -> Int {
            let n = try u32(); records += n; guard records <= Self.maxRules * 2 else { throw Failure.budget }; return n
        }
        finalAction = try action()
        names = try (0..<3).map { _ in
            let n = try u32(); guard n <= 1024 else { throw Failure.invalid }
            let s = try take(n); guard let name = String(bytes: data[s..<s+n], encoding: .utf8) else { throw Failure.invalid }; return name
        }
        var ranges: [(Int, Int)] = []
        for _ in 0..<3 {
            let n = try count(), s = try take(n * 5)
            var last: UInt32?
            for j in 0..<n {
                let i = s + j*5, ip = Self.word(data, i), prefix = data[i+4]
                guard prefix <= 32 else { throw Failure.invalid }
                let c = IPv4CIDR(network: ip, prefix: prefix)
                guard c.network == ip, last.map({ $0 < ip }) ?? true else { throw Failure.invalid }; last = c.end
            }
            ranges.append((s,n))
        }
        ips = ranges
        let n = try u32(); guard n <= Self.maxGroups else { throw Failure.budget }
        var parsed: [Group] = []
        for _ in 0..<n {
            let a = try action()
            let outboundSlot = data[try take(1)]
            guard outboundSlot < 5 else { throw Failure.invalid }
            let fallbackPolicy = data[try take(1)]
            var tables: [Table] = []
            for kind in 0..<3 {
                let rows = try count(), offsets = try take((rows+1)*4)
                if kind == 2 { keywords += rows; guard keywords <= Self.maxKeywords else { throw Failure.budget } }
                let size = Int(Self.word(data, offsets+4*rows)), blob = try take(size)
                guard Self.word(data, offsets) == 0 else { throw Failure.invalid }
                var prev = 0
                for j in 0..<rows {
                    let end = Int(Self.word(data, offsets + (j+1)*4))
                    guard end > prev, end <= size, end-prev <= 253 else { throw Failure.invalid }; prev = end
                }
                tables.append(Table(count: rows, offsets: offsets, blob: blob))
            }
            parsed.append(Group(action: a, outboundSlot: outboundSlot, fallbackPolicy: fallbackPolicy, tables: tables))
        }
        guard p == data.count else { throw Failure.invalid }
        groups = parsed
        hasProtectedDomainRules = parsed.contains { group in
            group.action != .direct && group.tables.contains { $0.count > 0 }
        }
    }
    static func encode(_ policy: CompiledPacketFilter) throws -> Data {
        var d = magic; d.append(Data(repeating: 0, count: 32))
        func put(_ n: UInt32) { var v = n.littleEndian; withUnsafeBytes(of: &v) { d.append(contentsOf: $0) } }
        func room(_ n: Int) throws { guard n <= maxBytes - d.count else { throw Failure.budget } }
        d.append(UInt8(slot(policy.finalAction)))
        for name in [policy.directRuleName, policy.proxyRuleName, policy.rejectRuleName] {
            let s = (name ?? "").utf8; guard s.count <= 1024 else { throw Failure.budget }; put(UInt32(s.count)); d.append(contentsOf: s)
        }
        for list in [policy.directIPv4, policy.proxyIPv4, policy.rejectIPv4] {
            try room(4 + list.count*5); put(UInt32(list.count))
            for c in list { put(c.network); d.append(c.prefix) }
        }
        let groups = policy.effectiveDomainGroups
        guard groups.count <= maxGroups else { throw Failure.budget }; put(UInt32(groups.count))
        for g in groups {
            guard g.exact.count + g.suffix.count + g.keyword.count <= maxRules else { throw Failure.budget }
            guard g.outboundSlot < 5 else { throw Failure.invalid }
            d.append(UInt8(slot(g.action)))
            d.append(g.outboundSlot)
            d.append(g.fallbackPolicy)
            for list in [g.exact, g.suffix, g.keyword] {
                let sorted = list.sorted { $0.utf8.lexicographicallyPrecedes($1.utf8) }
                try room(8 + sorted.count*4); put(UInt32(sorted.count)); put(0)
                var n = 0
                for s in sorted {
                    let len = s.utf8.count; guard (1...253).contains(len) else { throw Failure.invalid }
                    n += len; try room(n + 4); put(UInt32(n))
                }
                for s in sorted { d.append(contentsOf: s.utf8) }
            }
        }
        var h = SHA256(); d.withUnsafeBytes { h.update(bufferPointer: UnsafeRawBufferPointer(rebasing: $0[40...])) }
        d.replaceSubrange(8..<40, with: Array(h.finalize())); return d
    }
    private func cidr(_ action: RuleAction, _ j: Int) -> IPv4CIDR {
        let i = ips[Self.slot(action)].start + 5*j
        return IPv4CIDR(network: Self.word(bytes, i), prefix: bytes[i+4])
    }
    func cidrs(for action: RuleAction, limit: Int) throws -> [IPv4CIDR] {
        let n = ips[Self.slot(action)].count; guard n <= limit else { throw Failure.budget }; return (0..<n).map { cidr(action, $0) }
    }
    /// Non-throwing prefix-first reader: prioritizes broader supernets (/8~/24) over /32 leaves
    /// so kernel route tables never overflow or drop broad proxy/reject blocks due to fine-grained leaves.
    func cidrs(for action: RuleAction, maxCount: Int) -> (cidrs: [IPv4CIDR], truncated: Int) {
        let n = ips[Self.slot(action)].count
        guard maxCount > 0 else { return ([], n) }
        guard n > maxCount else { return ((0..<n).map { cidr(action, $0) }, 0) }
        let sorted = (0..<n).map { cidr(action, $0) }.sorted {
            if $0.prefix != $1.prefix { return $0.prefix < $1.prefix }
            return $0.network < $1.network
        }
        return (Array(sorted.prefix(maxCount)), n - maxCount)
    }
    func safeDirectCIDRs(limit: Int) -> [IPv4CIDR] {
        guard limit > 0, !hasProtectedDomainRules, finalAction != .reject else { return [] }
        var result: [IPv4CIDR] = []
        for i in 0..<min(ips[0].count, limit * 4) {
            let c = cidr(.direct, i)
            guard c.prefix > 0, !overlaps(c, .reject), !overlaps(c, .proxy) else { continue }
            result.append(c)
            if result.count == max(0, limit) { break }
        }
        return result
    }
    func overlaps(_ c: IPv4CIDR, action a: RuleAction) -> Bool { overlaps(c, a) }
    private func overlaps(_ c: IPv4CIDR, _ a: RuleAction) -> Bool {
        var lo = 0, hi = ips[Self.slot(a)].count
        while lo < hi { let m = (lo+hi)/2; if cidr(a,m).end < c.start { lo = m+1 } else { hi = m } }
        return lo < ips[Self.slot(a)].count && cidr(a,lo).start <= c.end
    }
    func contains(_ ip: UInt32, action: RuleAction) -> Bool { overlaps(IPv4CIDR(network: ip,prefix: 32), action) }
    private func chars(_ t: Table, _ j: Int) -> Data.SubSequence {
        let i = t.offsets+j*4, start = Int(Self.word(bytes,i)), end = Int(Self.word(bytes,i+4))
        return bytes[t.blob+start..<t.blob+end]
    }
    private func find(_ key: ArraySlice<UInt8>, in t: Table) -> Bool {
        var lo = 0, hi = t.count
        while lo < hi { let m = (lo+hi)/2, s = chars(t,m)
            if s.elementsEqual(key) { return true }; if s.lexicographicallyPrecedes(key) { lo = m+1 } else { hi = m }
        }; return false
    }
    func domainMatchDecision(_ host: String) -> (action: RuleAction, kind: String, outboundSlot: UInt8, fallbackPolicy: UInt8)? {
        let key = Array(host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")).utf8)[...]
        guard !key.isEmpty, key.count <= 253 else { return nil }
        for g in groups {
            if find(key, in: g.tables[0]) { return (g.action, "DOMAIN", g.outboundSlot, g.fallbackPolicy) }
            if g.tables[1].count != 0 {
                var suffix = key
                while !suffix.isEmpty {
                    if find(suffix, in: g.tables[1]) { return (g.action, "DOMAIN-SUFFIX", g.outboundSlot, g.fallbackPolicy) }
                    guard let dot = suffix.firstIndex(of: 46) else { break }; suffix = suffix[(dot+1)...]
                }
            }
            for i in 0..<g.tables[2].count {
                let k = chars(g.tables[2], i)
                if k.count <= key.count, key.indices.prefix(key.count-k.count+1).contains(where: { key[$0...].starts(with: k) }) {
                    return (g.action, "DOMAIN-KEYWORD", g.outboundSlot, g.fallbackPolicy)
                }
            }
        }
        return nil
    }
    func domainMatch(_ host: String) -> (action: RuleAction, kind: String)? {
        let key = Array(host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")).utf8)[...]
        guard !key.isEmpty, key.count <= 253 else { return nil }
        for g in groups {
            if find(key, in: g.tables[0]) { return (g.action,"DOMAIN") }
            if g.tables[1].count != 0 {
                var suffix = key
                while !suffix.isEmpty {
                    if find(suffix, in: g.tables[1]) { return (g.action,"DOMAIN-SUFFIX") }
                    guard let dot = suffix.firstIndex(of: 46) else { break }; suffix = suffix[(dot+1)...]
                }
            }
            for i in 0..<g.tables[2].count {
                let k = chars(g.tables[2],i)
                if k.count <= key.count, key.indices.prefix(key.count-k.count+1).contains(where: { key[$0...].starts(with: k) }) { return (g.action,"DOMAIN-KEYWORD") }
            }
        }; return nil
    }
    // Compatibility only: App-side callers needing the old materialized representation.
    func materialize() throws -> CompiledPacketFilter {
        let gs = groups.map { g -> SplitDomainGroup in
            func strings(_ i: Int) -> [String] { let t = g.tables[i]; return (0..<t.count).map { String(decoding: chars(t,$0),as: UTF8.self) } }
            return SplitDomainGroup(action: g.action, outboundSlot: g.outboundSlot, fallbackPolicy: g.fallbackPolicy, exact: strings(0), suffix: strings(1), keyword: strings(2))
        }
        return try CompiledPacketFilter.make(finalAction: finalAction, ips: Self.actions.map { try cidrs(for:$0,limit:Int.max) }, groups: gs, names: names.map { $0.isEmpty ? nil : $0 }, revision: revision)
    }
}

import Foundation

/// Downloads and parses remote split-routing rule subscriptions in multiple formats:
/// - MaxMind Country.mmdb (e.g. Hackl0us/GeoIP2-CN/Country.mmdb)
/// - Clash classical YAML (payload: - DOMAIN-SUFFIX,xxx / - IP-CIDR,xxx)
/// - Quantumult X .list / .conf (HOST, HOST-SUFFIX, HOST-KEYWORD, IP-CIDR)
/// - Plain-text CIDR / domain lists (e.g. CN-ip-cidr.txt)
enum SplitRuleFetcher {
    static let maxBytes = 15 * 1024 * 1024

    static func fetchAndParse(urlString: String) async throws -> ParsedRuleSet {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http" else {
            throw WARPError.message("请输入有效的 http 或 https 规则链接。")
        }

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 20
        config.timeoutIntervalForResource = 45
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }

        let (data, response) = try await session.data(from: url)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            let code = (response as? HTTPURLResponse)?.statusCode ?? -1
            throw WARPError.message("规则下载失败（HTTP \(code)）。")
        }
        guard !data.isEmpty, data.count <= maxBytes else {
            throw WARPError.message("规则文件为空或超过 15 MB 限制。")
        }

        if let mmdb = try? parseMaxMindMMDB(data) {
            return mmdb
        }
        return parseTextRules(data)
    }

    // MARK: - Multi-format Text Parser (.list / .conf / .yaml / .txt)

    static func parseTextRules(_ data: Data) -> ParsedRuleSet {
        let text = String(decoding: data, as: UTF8.self)
        var cidrs: [IPv4CIDR] = []
        var exact = Set<String>()
        var suffix = Set<String>()
        var keyword = Set<String>()

        for rawLine in text.split(whereSeparator: \.isNewline) {
            var line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") || line.hasPrefix("//") { continue }
            if line == "payload:" || line.hasPrefix("payload:") { continue }

            // Strip inline comments
            if let commentIdx = line.range(of: " #")?.lowerBound { line = String(line[..<commentIdx]) }
            if let commentIdx = line.range(of: "//")?.lowerBound { line = String(line[..<commentIdx]) }
            line = line.trimmingCharacters(in: .whitespacesAndNewlines)

            // Strip Clash YAML list prefix "- " and quotes
            if line.hasPrefix("- ") {
                line = String(line.dropFirst(2)).trimmingCharacters(in: .whitespacesAndNewlines)
            }
            line = line.trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
            if line.isEmpty { continue }

            let parts = line.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            if parts.count >= 2 {
                let kind = parts[0].uppercased()
                let value = parts[1].trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
                switch kind {
                case "IP-CIDR", "IP-CIDR4":
                    if let cidr = IPv4CIDR(cidrString: value) { cidrs.append(cidr) }
                case "HOST", "DOMAIN":
                    let clean = normalizeDomain(value)
                    if !clean.isEmpty { exact.insert(clean) }
                case "HOST-SUFFIX", "DOMAIN-SUFFIX":
                    let clean = normalizeDomain(value)
                    if !clean.isEmpty { suffix.insert(clean) }
                case "HOST-KEYWORD", "DOMAIN-KEYWORD":
                    let clean = value.lowercased()
                    if !clean.isEmpty { keyword.insert(clean) }
                default:
                    continue
                }
            } else {
                // Bare CIDR (e.g., CN-ip-cidr.txt) or bare domain / +.domain.com
                if let cidr = IPv4CIDR(cidrString: line) {
                    cidrs.append(cidr)
                } else if line.hasPrefix("+.") || line.hasPrefix(".") {
                    let clean = normalizeDomain(line.trimmingCharacters(in: CharacterSet(charactersIn: "+.")))
                    if !clean.isEmpty { suffix.insert(clean) }
                }
            }
        }

        return ParsedRuleSet(
            ipv4CIDRs: cidrs,
            exactDomains: Array(exact),
            domainSuffixes: Array(suffix),
            domainKeywords: Array(keyword)
        )
    }

    private static func normalizeDomain(_ raw: String) -> String {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        guard s.contains("."), !s.contains(" "), !s.contains("/") else { return "" }
        return s
    }

    // MARK: - Lightweight MaxMind MMDB IPv4 Extractor (for Country.mmdb)

    private static let mmdbMarker: [UInt8] = [0xAB, 0xCD, 0xEF] + Array("MaxMind.com".utf8)

    private static func parseMaxMindMMDB(_ data: Data) throws -> ParsedRuleSet {
        let bytes = [UInt8](data)
        guard bytes.count > 64 else { throw WARPError.message("not mmdb") }
        // Search marker within last 128 KB
        let searchStart = max(0, bytes.count - 131_072)
        var markerPos: Int? = nil
        if bytes.count >= mmdbMarker.count {
            var i = bytes.count - mmdbMarker.count
            while i >= searchStart {
                if bytes[i] == 0xAB && bytes[i + 1] == 0xCD && bytes[i + 2] == 0xEF {
                    var matched = true
                    for j in 3..<mmdbMarker.count where bytes[i + j] != mmdbMarker[j] {
                        matched = false; break
                    }
                    if matched { markerPos = i + mmdbMarker.count; break }
                }
                i -= 1
            }
        }
        guard let metaStart = markerPos else { throw WARPError.message("not mmdb") }

        let (nodeCount, recordSize, ipVersion) = parseMMDBMetadata(bytes: bytes, offset: metaStart)
        guard nodeCount > 0, recordSize == 24 || recordSize == 28 || recordSize == 32 else {
            throw WARPError.message("unsupported mmdb metadata")
        }
        let nodeByteSize = (recordSize * 2) / 8
        let treeSize = nodeCount * nodeByteSize
        guard treeSize <= bytes.count else { throw WARPError.message("corrupt mmdb") }

        // If IPv6 tree (ipVersion == 6), walk 96 zero bits to reach IPv4-mapped root (::/96)
        var rootNode = 0
        if ipVersion == 6 {
            for _ in 0..<96 {
                let next = readRecord(bytes: bytes, node: rootNode, bit: 0, recordSize: recordSize, nodeByteSize: nodeByteSize)
                if next >= nodeCount { break }
                rootNode = next
            }
        }

        var cidrs: [IPv4CIDR] = []
        var stack: [(node: Int, prefix: UInt8, addr: UInt32)] = [(rootNode, 0, 0)]
        stack.reserveCapacity(128)
        while let (node, prefix, addr) = stack.popLast() {
            if node == nodeCount { continue } // empty leaf
            if node > nodeCount {
                if prefix > 0 { cidrs.append(IPv4CIDR(network: addr, prefix: prefix)) }
                continue
            }
            guard prefix < 32 else { continue }
            let left = readRecord(bytes: bytes, node: node, bit: 0, recordSize: recordSize, nodeByteSize: nodeByteSize)
            let right = readRecord(bytes: bytes, node: node, bit: 1, recordSize: recordSize, nodeByteSize: nodeByteSize)
            let bitVal: UInt32 = UInt32(1) << UInt32(31 - prefix)
            stack.append((right, prefix + 1, addr | bitVal))
            stack.append((left, prefix + 1, addr))
        }

        return ParsedRuleSet(ipv4CIDRs: cidrs, exactDomains: [], domainSuffixes: [], domainKeywords: [])
    }

    private static func readRecord(bytes: [UInt8], node: Int, bit: Int, recordSize: Int, nodeByteSize: Int) -> Int {
        let base = node * nodeByteSize
        switch recordSize {
        case 24:
            let o = base + bit * 3
            return (Int(bytes[o]) << 16) | (Int(bytes[o + 1]) << 8) | Int(bytes[o + 2])
        case 28:
            let mid = Int(bytes[base + 3])
            if bit == 0 {
                return ((mid & 0xF0) << 20) | (Int(bytes[base]) << 16) | (Int(bytes[base + 1]) << 8) | Int(bytes[base + 2])
            } else {
                return ((mid & 0x0F) << 24) | (Int(bytes[base + 4]) << 16) | (Int(bytes[base + 5]) << 8) | Int(bytes[base + 6])
            }
        case 32:
            let o = base + bit * 4
            return (Int(bytes[o]) << 24) | (Int(bytes[o + 1]) << 16) | (Int(bytes[o + 2]) << 8) | Int(bytes[o + 3])
        default:
            return 0
        }
    }

    /// Minimal MMDB metadata extractor for `node_count`, `record_size`, and `ip_version`.
    private static func parseMMDBMetadata(bytes: [UInt8], offset: Int) -> (Int, Int, Int) {
        var nodeCount = 0
        var recordSize = 0
        var ipVersion = 4
        let keys: [(String, (Int) -> Void)] = [
            ("node_count", { nodeCount = $0 }),
            ("record_size", { recordSize = $0 }),
            ("ip_version", { ipVersion = $0 })
        ]
        for (key, setter) in keys {
            let keyBytes = Array(key.utf8)
            var i = offset
            while i + keyBytes.count + 2 < bytes.count {
                var match = true
                for j in 0..<keyBytes.count where bytes[i + j] != keyBytes[j] {
                    match = false; break
                }
                if match {
                    let valPos = i + keyBytes.count
                    let ctrl = bytes[valPos]
                    let typeNum = ctrl >> 5
                    let size = Int(ctrl & 0x1F)
                    // uint16 (5), uint32 (6)
                    if (typeNum == 5 || typeNum == 6), size <= 4, valPos + 1 + size <= bytes.count {
                        var v = 0
                        for k in 0..<size { v = (v << 8) | Int(bytes[valPos + 1 + k]) }
                        setter(v)
                    }
                    break
                }
                i += 1
            }
        }
        return (nodeCount, recordSize, ipVersion)
    }
}

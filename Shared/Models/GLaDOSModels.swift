import CryptoKit
import Foundation

enum GLaDOSSubscriptionFormat: String, Codable, CaseIterable, Sendable {
    case shadowrocket
    case singbox
    case mihomo

    var displayName: String {
        switch self {
        case .shadowrocket: return "Shadowrocket"
        case .singbox: return "Sing-box"
        case .mihomo: return "Mihomo (Clash)"
        }
    }
}

enum GLaDOSBypassDomains {
    /// GLaDOS subscription/DNS infrastructure domains that should bypass proxy or use direct DNS
    /// to prevent subscription update & DNS resolution loops.
    static let all: [String] = [
        ".dnsbot.net",
        ".gladns.com",
        ".gladns.net",
        ".glados-config.com",
        ".glados-config.net",
    ]
}

struct AnyTLSNode: Codable, Equatable, Identifiable, Sendable {
    let id: String
    var tag: String
    var server: String
    var port: Int
    var password: String
    var sni: String
    var alpn: [String]
    var insecure: Bool
    var udp: Bool
    var udpOverTcp: Bool
    var keepaliveCheckIntervalSeconds: Int
    var keepaliveTimeoutSeconds: Int
    var minIdleSession: Int
    var trafficMultiplier: Double
    var regionCode: String?
    var isFixedIP: Bool
    var sourceFormat: GLaDOSSubscriptionFormat

    init(
        id: String? = nil,
        tag: String,
        server: String,
        port: Int,
        password: String,
        sni: String? = nil,
        alpn: [String] = ["h2", "http/1.1"],
        insecure: Bool = false,
        udp: Bool = true,
        udpOverTcp: Bool = true,
        keepaliveCheckIntervalSeconds: Int = 30,
        keepaliveTimeoutSeconds: Int = 30,
        minIdleSession: Int = 0,
        trafficMultiplier: Double? = nil,
        regionCode: String? = nil,
        isFixedIP: Bool? = nil,
        sourceFormat: GLaDOSSubscriptionFormat = .singbox
    ) {
        self.tag = tag
        self.server = server
        self.port = port
        self.password = password
        self.sni = (sni?.isEmpty == false) ? sni! : server
        self.alpn = alpn.isEmpty ? ["h2", "http/1.1"] : alpn
        self.insecure = insecure
        self.udp = udp
        self.udpOverTcp = udpOverTcp
        self.keepaliveCheckIntervalSeconds = max(1, keepaliveCheckIntervalSeconds)
        self.keepaliveTimeoutSeconds = max(1, keepaliveTimeoutSeconds)
        self.minIdleSession = max(0, minIdleSession)
        self.trafficMultiplier = trafficMultiplier ?? Self.inferMultiplier(from: tag)
        self.regionCode = regionCode ?? Self.inferRegionCode(from: tag)
        self.isFixedIP = isFixedIP ?? Self.inferFixedIP(from: tag)
        self.sourceFormat = sourceFormat
        self.id = id ?? Self.stableID(tag: tag, server: server, port: port, sni: self.sni)
    }

    static func stableID(tag: String, server: String, port: Int, sni: String) -> String {
        let seed = "\(tag)|\(server)|\(port)|\(sni)"
        let digest = SHA256.hash(data: Data(seed.utf8))
        return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    static func inferMultiplier(from tag: String) -> Double {
        let upper = tag.uppercased()
        if upper.contains("-X5") || upper.contains(" X5") || upper.hasSuffix("X5") || upper.contains("X5-") {
            return 5.0
        }
        if upper.contains("-X2") || upper.contains(" X2") || upper.hasSuffix("X2") {
            return 2.0
        }
        return 1.0
    }

    static func inferFixedIP(from tag: String) -> Bool {
        let lower = tag.lowercased()
        return lower.contains("fixed ip") || lower.contains("fixed-ip") || lower.contains("固定")
    }

    static func inferRegionCode(from tag: String) -> String? {
        let upper = tag.uppercased()
        let known = ["JP", "SG", "US", "TW", "HK", "KR", "DE", "UK", "GB", "FR", "CA", "AU", "NL"]
        let tokens = upper.split { !$0.isLetter }
        for token in tokens {
            let s = String(token)
            if known.contains(s) {
                return s == "GB" ? "UK" : s
            }
        }
        return nil
    }

    func redactedForDisk() -> AnyTLSNode {
        var copy = self
        copy.password = ""
        return copy
    }
}

struct GLaDOSProxyGroup: Codable, Equatable, Identifiable, Sendable {
    enum GroupType: String, Codable, Sendable {
        case select
        case urlTest = "url-test"
        case loadBalance = "load-balance"
        case fallback

        init(raw: String) {
            switch raw.lowercased() {
            case "select", "selector":
                self = .select
            case "url-test", "urltest":
                self = .urlTest
            case "load-balance", "loadbalance":
                self = .loadBalance
            case "fallback":
                self = .fallback
            default:
                self = .select
            }
        }
    }

    var id: String { name }
    var name: String
    var type: GroupType
    var proxies: [String]
    var defaultProxy: String?
    var testURL: String?
    var intervalSeconds: Int?
    var toleranceMs: Int?
}

struct GLaDOSSubscriptionBundle: Codable, Equatable, Identifiable, Sendable {
    let id: String
    var name: String
    var format: GLaDOSSubscriptionFormat
    var nodes: [AnyTLSNode]
    var groups: [GLaDOSProxyGroup]
    var bypassDomains: [String]
    var updatedAt: Date
    var uploadBytes: Int64?
    var downloadBytes: Int64?
    var totalBytes: Int64?
    var expireTimestamp: TimeInterval?

    var usedBytes: Int64? {
        guard uploadBytes != nil || downloadBytes != nil else { return nil }
        return (uploadBytes ?? 0) + (downloadBytes ?? 0)
    }

    var remainingBytes: Int64? {
        guard let total = totalBytes, let used = usedBytes else { return nil }
        return max(0, total - used)
    }
}

struct RustOutboundSlotConfig: Codable, Equatable, Sendable {
    var slot: UInt8
    var id: String
    var label: String
    var kind: String // "anytls"
    var server: String
    var port: UInt16
    var password: String
    var sni: String
    var alpn: [String]
    var insecure: Bool
    var udp: Bool
    var idleCheckSecs: UInt64
    var idleTimeoutSecs: UInt64
    var minIdleSession: UInt32

    enum CodingKeys: String, CodingKey {
        case slot, id, label, kind, server, port, password, sni, alpn, insecure, udp
        case idleCheckSecs = "idle_check_secs"
        case idleTimeoutSecs = "idle_timeout_secs"
        case minIdleSession = "min_idle_session"
    }
}

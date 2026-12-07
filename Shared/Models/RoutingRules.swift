#if canImport(Clash)
import Clash
#endif
import CryptoKit
import Foundation

enum RoutingMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case split, global
    var id: String { rawValue }
    var label: LocalizedText { self == .split ? "分流" : "全局" }
}

enum RoutingRegion: String, Codable, CaseIterable, Identifiable, Sendable {
    case cn, ir, ru
    var id: String { rawValue }
    var label: LocalizedText {
        switch self {
        case .cn: return "中国"
        case .ir: return "伊朗"
        case .ru: return "俄罗斯"
        }
    }

    var providers: [RoutingProvider] {
        [
            .init(name: "vpn-domain", path: "common/vpn-domain.mrs", behavior: "domain", direct: false),
            .init(name: "lan-domain", path: "common/lan-domain.mrs", behavior: "domain"),
            .init(name: "lan-ip", path: "common/lan-ip.mrs", behavior: "ipcidr"),
            .init(name: "local-domain", path: "\(rawValue)/local-domain.mrs", behavior: "domain"),
            .init(name: "local-ip", path: "\(rawValue)/local-ip.mrs", behavior: "ipcidr")
        ]
    }
}

struct RoutingPreferences: Codable, Equatable, Sendable {
    var mode: RoutingMode = .split
    var region: RoutingRegion = .cn
}

struct RoutingProvider: Sendable {
    let name: String
    let path: String
    let behavior: String
    var direct = true

    var proxyRuleName: String { "\(AppIdentity.rulePrefix)-\(name)" }
}

struct RoutingManifest: Decodable, Sendable {
    struct Country: Decodable, Sendable { let providers: [String] }
    struct Asset: Decodable, Sendable {
        let behavior: String
        let format: String
        let bytes: Int
        let sha256: String

        func verify(_ data: Data) throws {
            guard data.count == bytes, RoutingManifest.hash(data) == sha256 else { throw RoutingRulesError.assetMismatch }
        }
    }

    static let host = "raw.githubusercontent.com"
    static let base = URL(string: "https://\(host)/FuckGFWall/trashvpn-rules/rules/")!
    static let manifestMaxBytes = 64 * 1024
    static let assetMaxBytes = 2 * 1024 * 1024
    let schema_version: Int
    let revision: String
    let countries: [String: Country]
    let providers: [String: Asset]

    init(data: Data, region: RoutingRegion) throws {
        guard data.count <= Self.manifestMaxBytes,
              let value = try? JSONDecoder().decode(Self.self, from: data),
              value.schema_version == 1, Self.isDigest(value.revision),
              value.countries[region.rawValue]?.providers == region.providers.map(\.path) else {
            throw RoutingRulesError.invalidManifest
        }
        for provider in region.providers {
            guard let asset = value.providers[provider.path], asset.behavior == provider.behavior,
                  asset.format == "mrs", (1...Self.assetMaxBytes).contains(asset.bytes), Self.isDigest(asset.sha256) else {
                throw RoutingRulesError.invalidManifest
            }
        }
        self = value
    }

    static func isDigest(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
    static func hash(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

enum RoutingRulesError: LocalizedError {
    case invalidManifest, assetMismatch, invalidRuleFile
    var errorDescription: String? {
        let value: LocalizedText
        switch self {
        case .invalidManifest: value = "路由规则清单格式无效。"
        case .assetMismatch: value = "路由文件与清单不匹配。"
        case .invalidRuleFile: value = "Mihomo 无法读取路由文件。"
        }
        return value.localized()
    }
}

struct RoutingSnapshot: Equatable, Sendable {
    let region: RoutingRegion
    let revision: String
    let updatedAt: Date
    var relativePath: String { "routing/\(region.rawValue)/\(revision)" }

    func ruleProviders() -> [String: [String: String]] {
        Dictionary(uniqueKeysWithValues: region.providers.map { provider in
            (provider.proxyRuleName, ["type": "file", "format": "mrs", "behavior": provider.behavior,
                "path": "\(relativePath)/\(provider.path)"])
        })
    }

    func rules(egress: String) -> [String] {
        // These connections must use WARP even if community rules classify the destination as local.
        let controls = [RoutingManifest.host, "www.cloudflare.com", "cp.cloudflare.com"].map { "DOMAIN,\($0),\(egress)" }
        return controls + ["IP-CIDR,1.1.1.1/32,\(egress),no-resolve", "IP-CIDR6,2606:4700:4700::1111/128,\(egress),no-resolve"]
            + region.providers.map { provider in
                "RULE-SET,\(provider.proxyRuleName),\(provider.direct ? "DIRECT" : egress)" + (provider.behavior == "ipcidr" ? ",no-resolve" : "")
            } + ["MATCH,\(egress)"]
    }
}

struct RoutingRuleStore: Sendable {
    var home: URL? = nil
    private var bundled: URL? { Bundle.main.url(forResource: "BundledRoutingRules", withExtension: nil) }

    private func directory(_ region: RoutingRegion) throws -> URL {
        try (home ?? WARPConfiguration.container().appendingPathComponent("t", isDirectory: true).appendingPathComponent("working", isDirectory: true))
            .appendingPathComponent("routing", isDirectory: true).appendingPathComponent(region.rawValue, isDirectory: true)
    }

    private func read(_ file: URL, limit: Int) throws -> Data {
        let size = try file.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
        guard size.isRegularFile == true, let bytes = size.fileSize, bytes <= limit else { throw RoutingRulesError.invalidRuleFile }
        return try Data(contentsOf: file)
    }

    private func snapshot(region: RoutingRegion, at folder: URL) throws -> RoutingSnapshot {
        let manifest = try RoutingManifest(data: read(folder.appendingPathComponent("manifest.json"), limit: RoutingManifest.manifestMaxBytes), region: region)
        for provider in region.providers {
            let asset = manifest.providers[provider.path]!
            try asset.verify(read(folder.appendingPathComponent(provider.path), limit: asset.bytes))
        }
        let stamp = try read(folder.appendingPathComponent("updated-at"), limit: 64)
        guard let date = ISO8601DateFormatter().date(from: String(decoding: stamp, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw RoutingRulesError.invalidManifest
        }
        return RoutingSnapshot(region: region, revision: manifest.revision, updatedAt: date)
    }

    func snapshot(region: RoutingRegion, revision: String) throws -> RoutingSnapshot {
        guard RoutingManifest.isDigest(revision) else { throw RoutingRulesError.invalidManifest }
        let value = try snapshot(region: region, at: directory(region).appendingPathComponent(revision))
        guard value.revision == revision else { throw RoutingRulesError.invalidManifest }
        return value
    }

    func current(region: RoutingRegion) throws -> RoutingSnapshot? {
        let root = try directory(region)
        if let pointer = try? read(root.appendingPathComponent("current"), limit: 64),
           let current = try? snapshot(region: region, revision: String(decoding: pointer, as: UTF8.self)) { return current }
        guard region == .cn, let bundled, let bundledSnapshot = try? snapshot(region: region, at: bundled) else { return nil }
        if let cached = try? snapshot(region: region, revision: bundledSnapshot.revision) { return cached }
        let data = try read(bundled.appendingPathComponent("manifest.json"), limit: RoutingManifest.manifestMaxBytes)
        let assets = try Dictionary(uniqueKeysWithValues: region.providers.map {
            ($0.path, try read(bundled.appendingPathComponent($0.path), limit: RoutingManifest.assetMaxBytes))
        })
        return try stage(region: region, manifestData: data, assets: assets, date: bundledSnapshot.updatedAt)
    }

    func stage(region: RoutingRegion, manifestData: Data, assets: [String: Data], date: Date = Date()) throws -> RoutingSnapshot {
        let manifest = try RoutingManifest(data: manifestData, region: region)
        let root = try directory(region)
        let destination = root.appendingPathComponent(manifest.revision, isDirectory: true)
        if let existing = try? snapshot(region: region, revision: manifest.revision) { return existing }
        let files = FileManager.default
        let staging = root.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try files.createDirectory(at: staging, withIntermediateDirectories: true)
        defer { try? files.removeItem(at: staging) }
        for provider in region.providers {
            guard let data = assets[provider.path] else { throw RoutingRulesError.assetMismatch }
            try manifest.providers[provider.path]!.verify(data)
            let validRule: Bool
            #if canImport(Clash)
            var count = 0
            var error: NSError?
            validRule = ClashProviderEntryCountForIOS("rule", provider.behavior, "mrs", data, &count, &error) && count > 0
            #else
            validRule = !data.isEmpty
            #endif
            guard validRule else {
                throw RoutingRulesError.invalidRuleFile
            }
            let output = staging.appendingPathComponent(provider.path)
            try files.createDirectory(at: output.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: output)
        }
        try manifestData.write(to: staging.appendingPathComponent("manifest.json"))
        try Data(ISO8601DateFormatter().string(from: date).utf8).write(to: staging.appendingPathComponent("updated-at"))
        do { try files.moveItem(at: staging, to: destination) }
        catch {
            // A second process may have installed the bundled snapshot while we were validating it.
            if let existing = try? snapshot(region: region, revision: manifest.revision) { return existing }
            guard files.fileExists(atPath: destination.path) else { throw error }
            _ = try files.replaceItemAt(destination, withItemAt: staging)
        }
        return RoutingSnapshot(region: region, revision: manifest.revision, updatedAt: date)
    }

    func activate(_ snapshot: RoutingSnapshot) throws {
        let root = try directory(snapshot.region)
        let previous = try? current(region: snapshot.region)
        try Data(snapshot.revision.utf8).write(to: root.appendingPathComponent("current"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        let running = (try? ActiveTunnelStore().load())?.routingRevision
        let keep = Set([snapshot.revision, previous?.revision, running].compactMap { $0 })
        for entry in (try? FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: nil)) ?? []
            where RoutingManifest.isDigest(entry.lastPathComponent) && !keep.contains(entry.lastPathComponent) {
            try? FileManager.default.removeItem(at: entry)
        }
    }

    func retire(region: RoutingRegion) throws {
        let folder = try directory(region)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try Data().write(to: folder.appendingPathComponent("retired"), options: .atomic)
    }

    func discardRetired(keeping protected: Set<RoutingRegion>) throws {
        let files = FileManager.default
        for region in RoutingRegion.allCases where !protected.contains(region) {
            let folder = try directory(region)
            if files.fileExists(atPath: folder.appendingPathComponent("retired").path) {
                try files.removeItem(at: folder)
            }
        }
    }
}

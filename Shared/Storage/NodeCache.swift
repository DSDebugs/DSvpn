import Foundation

struct NodeCache: Codable, Equatable, Sendable {
    static let lifetime: TimeInterval = 6 * 60 * 60
    static let historyLifetime: TimeInterval = 7 * UserSettings.secondsPerDay
    let schema: Int
    let kind: WARPProtocol
    let accountFingerprint: String
    let createdAt: Date
    let expiresAt: Date
    let results: [ProbeResult]
    private var oldestRetainedMeasurement: Date?
    private var family: IPAddressFamily?
    private var measurementFingerprint: String?
    private var sampleCount: Int?
    private var qualityProfile: ProbeQualityProfile?
    let warpLayers: WARPLayers?
    var addressFamily: IPAddressFamily { family ?? .ipv4 }
    private var measuredStrength: UserSettings.Strength? { UserSettings.Strength.allCases.first { $0.rounds == sampleCount } }

    init(account: WARPAccount, results: [ProbeResult], now: Date, family: IPAddressFamily = .ipv4, settings: UserSettings? = nil, previous: NodeCache? = nil) throws {
        let layers = account.kind == .wwarp ? settings?.warpLayers ?? results.first?.endpoint.route?.layers : nil
        let usable = results.filter { result in
            result.endpoint.kind == account.kind && result.endpoint.family == family && result.endpoint.isValid && result.median != nil
                && result.endpoint.route?.layers == layers
                && (settings.map { result.qualifies(settings: $0) } ?? (result.samples.count == 3))
        }.sorted(by: ProbeResult.isBetter)
        guard account.isRegistered, !usable.isEmpty else { throw WARPError.message("没有通过完整验证的节点，未更新缓存。") }
        schema = settings == nil ? 1 : 5
        kind = account.kind; accountFingerprint = account.fingerprint
        self.results = Array(usable.prefix(settings?.strength.cacheSize ?? usable.count))
        // A retained history hint keeps the expiry of its original measurement.
        if let previous, previous.accountFingerprint == account.fingerprint {
            oldestRetainedMeasurement = self.results.filter { previous.results.contains($0) }.map(\.testedAt).min().map { min($0, now) }
        }
        createdAt = now
        expiresAt = settings?.cacheExpiry(from: oldestRetainedMeasurement ?? now) ?? now.addingTimeInterval(Self.lifetime)
        self.family = family; qualityProfile = nil; warpLayers = layers
        measurementFingerprint = settings?.measurementFingerprint; sampleCount = settings?.strength.minimumRounds
    }

    static func isRecentHistory(_ result: ProbeResult, now: Date) -> Bool {
        let age = now.timeIntervalSince(result.testedAt)
        return age >= 0 && age < historyLifetime
    }

    fileprivate var optimizationStrength: UserSettings.Strength? {
        if schema == 5 { return UserSettings.Strength.allCases.first { $0.minimumRounds == sampleCount } }
        return qualityProfile?.strength ?? measuredStrength
    }

    func expiry(settings: UserSettings) -> Date { settings.cacheExpiry(from: oldestRetainedMeasurement ?? createdAt) }

    private var hasValidRecordedExpiry: Bool {
        if expiresAt == .distantFuture { return true }
        let duration = expiresAt.timeIntervalSince(oldestRetainedMeasurement ?? createdAt)
        if duration == 6 * 3600 || duration == 12 * 3600 { return true } // Legacy sub-day policies.
        let days = duration / UserSettings.secondsPerDay
        return days >= 1 && days <= Double(UserSettings.validCacheDays.upperBound) && days.rounded() == days
    }

    /// Validate against the originally recorded policy so permanent caches and exports survive preference changes.
    func canExport(for account: WARPAccount, family: IPAddressFamily) -> Bool {
        guard [3, 4, 5].contains(schema), account.isRegistered, account.kind == kind, account.fingerprint == accountFingerprint,
              addressFamily == family, (kind == .wwarp) == (warpLayers != nil), !results.isEmpty,
              Set(results.map { $0.endpoint.id }).count == results.count else { return false }
        return results.allSatisfy { result in
            guard result.endpoint.kind == kind, result.endpoint.family == family, result.endpoint.isValid,
                  result.endpoint.route?.layers == warpLayers else { return false }
            if schema == 5 { return result.qualityVersion == 4 && result.samples.count == sampleCount && result.passedTraceVerification }
            if schema == 4 { return qualityProfile.map { result.qualifies($0) } == true }
            return result.qualityVersion == 2 && measuredStrength.map { result.qualifies($0) } == true
        }
    }

    func isValid(for account: WARPAccount, now: Date, family: IPAddressFamily = .ipv4, settings: UserSettings? = nil) -> Bool {
        var configuration = (settings ?? UserSettings()).forProtocol(kind); configuration.addressFamily = family
        guard account.isRegistered, account.kind == kind, account.fingerprint == accountFingerprint, addressFamily == family,
              configuration.activeLayers == warpLayers else { return false }
        if settings == nil && schema == 1 {
            return expiresAt.timeIntervalSince(createdAt) == Self.lifetime && now >= createdAt && now < expiresAt
                && !results.isEmpty && results.allSatisfy { $0.endpoint.kind == kind && $0.endpoint.family == family && $0.endpoint.isValid && $0.samples.count == 3 && $0.median != nil }
        }
        guard canExport(for: account, family: family), hasValidRecordedExpiry else { return false }
        if configuration.cacheNeverExpires { return true }
        return measurementFingerprint == configuration.measurementFingerprint && now >= createdAt && now < expiry(settings: configuration)
            && schema == 5 && sampleCount == configuration.strength.minimumRounds
    }
}

protocol NodeCacheStoring: Sendable {
    func load(_ kind: WARPProtocol) throws -> NodeCache?
    func load(_ kind: WARPProtocol, family: IPAddressFamily) throws -> NodeCache?
    func load(_ kind: WARPProtocol, family: IPAddressFamily, layers: WARPLayers?) throws -> NodeCache?
    func save(_ cache: NodeCache) throws
}

extension NodeCacheStoring {
    func load(_ kind: WARPProtocol, family: IPAddressFamily) throws -> NodeCache? {
        let cache = try load(kind)
        return cache?.addressFamily == family ? cache : nil
    }
    func load(_ kind: WARPProtocol, family: IPAddressFamily, layers: WARPLayers?) throws -> NodeCache? {
        let layers = kind == .wwarp ? layers ?? WARPLayers() : nil
        let cache = try load(kind, family: family)
        return cache?.warpLayers == layers ? cache : nil
    }
    func load(for settings: UserSettings) throws -> NodeCache? {
        let configuration = settings.connectionSettings
        return try load(configuration.tunnelProtocol, family: configuration.addressFamily, layers: configuration.activeLayers)
    }
}

struct NodeCacheStore: NodeCacheStoring {
    var root: URL?
    private func directory() throws -> URL {
        try root ?? WARPConfiguration.container().appendingPathComponent("node-cache")
    }

    private func url(_ kind: WARPProtocol, family: IPAddressFamily, layers: WARPLayers?) throws -> URL {
        let directory = try directory()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        // Preserve the stage-two IPv4 cache path; old files decode as IPv4.
        return directory.appendingPathComponent("\(kind.storageKey(layers: layers))\(family == .ipv6 ? "-ipv6" : "").json")
    }
    func load(_ kind: WARPProtocol) throws -> NodeCache? {
        try load(kind, family: .ipv4)
    }
    func load(_ kind: WARPProtocol, family: IPAddressFamily) throws -> NodeCache? {
        try load(kind, family: family, layers: nil)
    }
    func load(_ kind: WARPProtocol, family: IPAddressFamily, layers: WARPLayers?) throws -> NodeCache? {
        let layers = kind == .wwarp ? layers ?? WARPLayers() : nil
        let path = try url(kind, family: family, layers: layers)
        guard FileManager.default.fileExists(atPath: path.path) else { return nil }
        // A damaged cache is replaceable; account/keychain failures must remain visible.
        guard let data = try? Data(contentsOf: path), let cache = try? JSONDecoder().decode(NodeCache.self, from: data),
              cache.kind == kind, cache.addressFamily == family, cache.warpLayers == layers else { return nil }
        return cache
    }
    func save(_ cache: NodeCache) throws {
        try write(cache)
        guard cache.schema == 5, let strength = cache.optimizationStrength else { return }
        do { try historyStore(strength: strength).write(cache) }
        catch { Diagnostics.record("could not save node optimization history: \(error.localizedDescription)", process: "app") }
    }

    private func write(_ cache: NodeCache) throws {
        try JSONEncoder().encode(cache).write(to: url(cache.kind, family: cache.addressFamily, layers: cache.warpLayers),
            options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    private func historyStore(strength: UserSettings.Strength) throws -> Self {
        NodeCacheStore(root: try directory().appendingPathComponent("history").appendingPathComponent(strength.rawValue))
    }

    func optimizationHints(for account: WARPAccount, family: IPAddressFamily, strength: UserSettings.Strength,
                           previous: NodeCache?, now: Date = Date(), layers: WARPLayers? = nil) -> [WARPEndpoint] {
        let layers = account.kind == .wwarp ? layers ?? WARPLayers() : nil
        let tiers = [strength] + UserSettings.Strength.allCases.filter { $0 != strength }
        var seen = Set<String>()
        var hints: [WARPEndpoint] = []
        for tier in tiers {
            let archived = try? historyStore(strength: tier).load(account.kind, family: family, layers: layers)
            var snapshots = [archived].compactMap { $0 }
            if let previous, previous.optimizationStrength == tier || (tier == strength && previous.optimizationStrength == nil) {
                snapshots.insert(previous, at: 0)
            }
            for snapshot in snapshots where snapshot.warpLayers == layers && snapshot.canExport(for: account, family: family) {
                for result in snapshot.results where NodeCache.isRecentHistory(result, now: now) {
                    if seen.insert(result.endpoint.id).inserted { hints.append(result.endpoint) }
                }
            }
        }
        return hints
    }
}

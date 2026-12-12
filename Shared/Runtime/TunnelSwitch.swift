import Foundation

struct CachedNodeChoice: Equatable, Sendable {
    let endpoint: WARPEndpoint
    let automatic: Bool
    static func resolve(_ cache: NodeCache, stored: String?, measurements: [String: NodeMeasurement] = [:]) -> Self? {
        if let stored, stored != "auto", let endpoint = cache.results.first(where: { $0.endpoint.id == stored })?.endpoint {
            return Self(endpoint: endpoint, automatic: false)
        }
        return rankedEndpoints(in: cache, measurements: measurements).first.map { Self(endpoint: $0, automatic: true) }
    }

    static func rankedEndpoints(in cache: NodeCache, measurements: [String: NodeMeasurement]) -> [WARPEndpoint] {
        let indexed = Array(cache.results.map(\.endpoint).enumerated())
        let measuredOK = indexed
            .compactMap { idx, ep -> (Int, WARPEndpoint, Int)? in
                guard let ms = measurements[ep.id]?.latencyMS, ms > 0 else { return nil }
                return (idx, ep, ms)
            }
            .sorted { lhs, rhs in
                if lhs.2 != rhs.2 { return lhs.2 < rhs.2 }
                return lhs.0 < rhs.0
            }
            .map(\.1)
        let unmeasured = indexed
            .filter { measurements[$0.element.id]?.latencyMS == nil }
            .map(\.element)
        let failed = indexed
            .filter { (measurements[$0.element.id]?.latencyMS ?? 0) < 0 }
            .map(\.element)
        return measuredOK + unmeasured + failed
    }
}

enum CachedTunnelTarget {
    /// A cache must match the running network snapshot; queued MTU/DNS changes stay queued.
    static func load(kind: WARPProtocol, running: UserSettings, latest: UserSettings,
        accounts: any AccountStoring, caches: any NodeCacheStoring, now: Date = Date()) throws -> NodeCache? {
        let settings = running.forProtocol(kind).withCachePolicy(from: latest)
        guard settings.addressFamily == running.addressFamily,
              let account = try accounts.load(kind), let cache = try caches.load(for: settings),
              cache.isValid(for: account, now: now, family: settings.addressFamily, settings: settings) else { return nil }
        return cache
    }
}

extension UserSettings {
    func forProtocol(_ kind: WARPProtocol) -> Self { var value = self; value.tunnelProtocol = kind; return value }
}

struct ActiveTunnelState: Codable, Equatable, Sendable {
    let sessionID: UUID
    let startedAt: Date
    let endpoint: WARPEndpoint
    let settings: UserSettings
    let automatic: Bool
    var revision: Int = 0
    var lastRequestID: UUID? = nil
    var tunOpenCount: Int = 1
    var routingRevision: String? = nil
    var gladosNodeID: String? = nil
    var gladosNodeName: String? = nil
    var gladosServer: String? = nil
    var gladosPort: Int? = nil

    func selecting(_ endpoint: WARPEndpoint, automatic: Bool, requestID: UUID, settings: UserSettings) -> Self {
        var next = Self(sessionID: sessionID, startedAt: startedAt, endpoint: endpoint, settings: settings, automatic: automatic)
        next.revision = revision + 1; next.lastRequestID = requestID; next.tunOpenCount = tunOpenCount
        next.routingRevision = routingRevision
        return next
    }
}

struct ActiveTunnelStore {
    var root: URL?
    private func url() throws -> URL { try (root ?? WARPConfiguration.container()).appendingPathComponent("active-tunnel.json") }
    private func lockURL() throws -> URL { try (root ?? WARPConfiguration.container()).appendingPathComponent(".active-tunnel.lock") }
    func load() throws -> ActiveTunnelState? {
        let url = try url()
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        return try JSONDecoder().decode(ActiveTunnelState.self, from: Data(contentsOf: url))
    }
    func save(_ value: ActiveTunnelState) throws {
        try CrossProcessFileLock.withLock(at: try lockURL()) {
            try JSONEncoder().encode(value).write(to: url(), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }
    func remove(sessionID: UUID) throws {
        try CrossProcessFileLock.withLock(at: try lockURL()) {
            guard try load()?.sessionID == sessionID else { return }
            try FileManager.default.removeItem(at: url())
        }
    }
}

struct TunnelSwitchRequest: Codable, Sendable {
    struct RoutingUpdate: Codable, Sendable {
        let preferences: RoutingPreferences
        let revision: String?
    }
    let id: UUID
    let sessionID: UUID
    let expectedRevision: Int
    let endpoint: WARPEndpoint
    let automatic: Bool
    var measurementCacheCreatedAt: Date? = nil
    var routing: RoutingUpdate? = nil
    var failedEndpointIDs: [String]? = nil

    func usesMeasurementCache(_ cache: NodeCache, runningCache: NodeCache?, account: WARPAccount, current: ActiveTunnelState) -> Bool {
        // A live measurement may recheck expired nodes from the cache used by this tunnel.
        measurementCacheCreatedAt == cache.createdAt && runningCache == cache
            && endpoint.kind == current.endpoint.kind
            && cache.canExport(for: account, family: current.settings.addressFamily)
    }
    func isConfirmed(by state: ActiveTunnelState) -> Bool {
        state.sessionID == sessionID && state.lastRequestID == id && state.revision > expectedRevision
            && state.endpoint == endpoint && state.automatic == automatic
            && endpoint.matches(state.settings)
            && (routing.map { $0.preferences == state.settings.routing && $0.revision == state.routingRevision } ?? true)
    }
    func validate(current: ActiveTunnelState) throws {
        guard sessionID == current.sessionID, endpoint.isValid, endpoint.family == current.settings.addressFamily,
              expectedRevision == current.revision || current.lastRequestID == id else {
            throw WARPError.message("隧道状态已变化，请重试切换。")
        }
        if current.lastRequestID == id, current.endpoint != endpoint || current.automatic != automatic {
            throw WARPError.message("切换请求与已完成的请求不一致。")
        }
        if let routing {
            guard endpoint == current.endpoint, automatic == current.automatic,
                  routing.revision.map(RoutingManifest.isDigest) ?? true,
                  routing.preferences.mode == .split || routing.revision == nil,
                  current.lastRequestID != id || isConfirmed(by: current) else {
                throw WARPError.message("无效的路由切换请求。")
            }
        }
    }
}

struct TunnelSwitchReply: Codable, Sendable {
    let requestID: UUID
    let success: Bool
    let state: ActiveTunnelState?
    let error: String?
}

/// App Group file-based hot-switch command channel.
/// Provides a reliable fallback when `NETunnelProviderSession.sendProviderMessage` returns nil under self-signing.
final class TunnelSwitchCommandStore: @unchecked Sendable {
    static let shared = TunnelSwitchCommandStore()
    private let lock = NSLock()
    private static let writeOptions: Data.WritingOptions = [.atomic, .completeFileProtectionUntilFirstUserAuthentication]

    func switchDirectoryURL() throws -> URL {
        let dir = try WARPConfiguration.container().appendingPathComponent("ipc-switch", isDirectory: true)
        if !FileManager.default.fileExists(atPath: dir.path) {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        return dir
    }

    private func requestURL() throws -> URL {
        try switchDirectoryURL().appendingPathComponent("switch-request.json")
    }

    private func replyURL() throws -> URL {
        try switchDirectoryURL().appendingPathComponent("switch-reply.json")
    }

    private func lockURL() throws -> URL {
        try switchDirectoryURL().appendingPathComponent(".switch-ipc.lock")
    }

    func writeRequest(_ request: TunnelSwitchRequest) throws {
        lock.lock(); defer { lock.unlock() }
        try CrossProcessFileLock.withLock(at: try lockURL()) {
            let data = try JSONEncoder().encode(request)
            try data.write(to: requestURL(), options: Self.writeOptions)
        }
    }

    func loadRequest() -> TunnelSwitchRequest? {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? requestURL(),
              FileManager.default.fileExists(atPath: url.path),
              let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(TunnelSwitchRequest.self, from: data)
    }

    func removeRequest(id: UUID) {
        lock.lock(); defer { lock.unlock() }
        guard let lurl = try? lockURL() else { return }
        CrossProcessFileLock.withLock(at: lurl) {
            guard let url = try? requestURL(),
                  let data = try? Data(contentsOf: url),
                  let existing = try? JSONDecoder().decode(TunnelSwitchRequest.self, from: data),
                  existing.id == id else { return }
            try? FileManager.default.removeItem(at: url)
        }
    }

    func writeReply(_ reply: TunnelSwitchReply) {
        lock.lock(); defer { lock.unlock() }
        guard let lurl = try? lockURL() else { return }
        CrossProcessFileLock.withLock(at: lurl) {
            guard let url = try? replyURL(),
                  let data = try? JSONEncoder().encode(reply) else { return }
            try? data.write(to: url, options: Self.writeOptions)
        }
    }

    func loadReply(for requestID: UUID) -> TunnelSwitchReply? {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? replyURL(),
              let data = try? Data(contentsOf: url),
              let reply = try? JSONDecoder().decode(TunnelSwitchReply.self, from: data),
              reply.requestID == requestID else { return nil }
        return reply
    }

    func clearAll() {
        lock.lock(); defer { lock.unlock() }
        if let u = try? requestURL() { try? FileManager.default.removeItem(at: u) }
        if let u = try? replyURL() { try? FileManager.default.removeItem(at: u) }
    }
}

struct TunnelReloadFailure: LocalizedError {
    let message: LocalizedText
    let mayHaveChangedCore: Bool
    var errorDescription: String? { message.localized() }
}
struct TunnelSwitchFailure: LocalizedError {
    let message: LocalizedText
    let restored: Bool
    var errorDescription: String? { message.localized() }
}

/// A failed pre-commit reload keeps the old core; partial commits and later errors require rollback.
/// Called on the provider's serial queue. It never creates or stops a system VPN session.
struct TunnelSwitchTransaction {
    var installUnionRoutes: () throws -> Void
    var closeConnections: () -> Void
    var reloadTarget: () throws -> Void
    var installTargetRoutes: () throws -> Void
    var saveTarget: () throws -> Void
    var reloadPrevious: () throws -> Void
    var installPreviousRoutes: () throws -> Void
    var savePrevious: () throws -> Void

    func perform() throws {
        var changedCore = false, attemptedSave = false
        do {
            try installUnionRoutes()
            closeConnections()
            do { try reloadTarget(); changedCore = true }
            catch { changedCore = (error as? TunnelReloadFailure)?.mayHaveChangedCore ?? true; throw error }
            closeConnections()
            try installTargetRoutes()
            attemptedSave = true
            try saveTarget()
        } catch {
            do {
                if changedCore { closeConnections(); try reloadPrevious() }
                try installPreviousRoutes()
                if attemptedSave { try savePrevious() }
            } catch {
                throw TunnelSwitchFailure(message: "热切换失败且无法恢复原隧道，VPN 已停止，请手动重新连接。", restored: false)
            }
            throw TunnelSwitchFailure(message: "热切换失败，已保留原节点：\(error.localizedDescription)", restored: true)
        }
    }

    func performAsync(
        installUnionRoutesAsync: @escaping (@escaping (Error?) -> Void) -> Void,
        installTargetRoutesAsync: @escaping (@escaping (Error?) -> Void) -> Void,
        installPreviousRoutesAsync: @escaping (@escaping (Error?) -> Void) -> Void,
        completion: @escaping (Error?) -> Void
    ) {
        var changedCore = false
        var attemptedSave = false

        func rollback(for cause: Error) {
            do {
                if changedCore {
                    closeConnections()
                    try reloadPrevious()
                }
            } catch {
                completion(TunnelSwitchFailure(message: "热切换失败且无法恢复原隧道，VPN 已停止，请手动重新连接。", restored: false))
                return
            }
            installPreviousRoutesAsync { restoreErr in
                if restoreErr != nil {
                    completion(TunnelSwitchFailure(message: "热切换失败且无法恢复原隧道，VPN 已停止，请手动重新连接。", restored: false))
                    return
                }
                if attemptedSave {
                    do {
                        try savePrevious()
                    } catch {
                        completion(TunnelSwitchFailure(message: "热切换失败且无法恢复原隧道，VPN 已停止，请手动重新连接。", restored: false))
                        return
                    }
                }
                completion(TunnelSwitchFailure(message: "热切换失败，已保留原节点：\(cause.localizedDescription)", restored: true))
            }
        }

        installUnionRoutesAsync { unionErr in
            if let unionErr {
                rollback(for: unionErr)
                return
            }
            closeConnections()
            do {
                try reloadTarget()
                changedCore = true
            } catch {
                changedCore = (error as? TunnelReloadFailure)?.mayHaveChangedCore ?? true
                rollback(for: error)
                return
            }
            closeConnections()
            installTargetRoutesAsync { targetErr in
                if let targetErr {
                    rollback(for: targetErr)
                    return
                }
                attemptedSave = true
                do {
                    try saveTarget()
                    completion(nil)
                } catch {
                    rollback(for: error)
                }
            }
        }
    }
}

/// Tracks endpoints that recently failed or blackholed so in-extension failover avoids them until TTL expiry.
struct WatchdogFailedEndpointTable: Sendable {
    static let defaultTTL: TimeInterval = 600
    let ttl: TimeInterval
    private(set) var entries: [String: TimeInterval] = [:]

    init(ttl: TimeInterval = Self.defaultTTL) {
        self.ttl = ttl
    }

    mutating func pruneExpired(now: TimeInterval) {
        entries = entries.filter { now - $0.value < ttl }
    }

    mutating func markFailed(_ endpointIDs: [String], now: TimeInterval, excluding excludedID: String? = nil) {
        pruneExpired(now: now)
        for id in endpointIDs where !id.isEmpty && id != excludedID {
            entries[id] = now
        }
    }

    mutating func clear(_ endpointID: String) {
        entries.removeValue(forKey: endpointID)
    }

    mutating func reset() {
        entries.removeAll(keepingCapacity: false)
    }

    func activeIDs(now: TimeInterval, excluding excludedID: String? = nil) -> [String] {
        entries.compactMap { id, ts in
            guard now - ts < ttl, id != excludedID else { return nil }
            return id
        }
    }

    mutating func selectFailoverCandidate(
        in endpoints: [WARPEndpoint],
        current: WARPEndpoint,
        preferences: UserSettings,
        now: TimeInterval
    ) -> WARPEndpoint? {
        let currentID = current.id
        pruneExpired(now: now)
        entries[currentID] = now
        var candidates = endpoints.filter {
            $0.id != currentID && $0.matches(preferences) && entries[$0.id] == nil
        }
        if candidates.isEmpty {
            entries = [currentID: now]
            candidates = endpoints.filter { $0.id != currentID && $0.matches(preferences) }
        }
        // Prefer an endpoint on a different UDP port to bypass single-port QoS/UDP blackholing.
        return candidates.first(where: { $0.port != current.port }) ?? candidates.first
    }
}

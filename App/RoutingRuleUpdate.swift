import Clash
import Foundation
import Network

struct RoutingUpdateProgress: Sendable {
    let title: LocalizedText
    let fraction: Double?
}

enum RoutingDownloadPath: Equatable, Sendable {
    case direct, vpn, changing
}

struct RoutingRuleUpdater: Sendable {
    typealias Progress = @Sendable (RoutingUpdateProgress) async -> Void
    let path: @Sendable () async -> RoutingDownloadPath
    let store = RoutingRuleStore()

    func fetch(settings: UserSettings, current: RoutingSnapshot?, progress: @escaping Progress) async throws -> RoutingSnapshot? {
        for attempt in 0..<2 {
            do { return try await fetchOnCurrentPath(settings: settings, current: current, progress: progress) }
            catch RoutingDownloadError.pathChanged where attempt == 0 { continue }
        }
        throw RoutingDownloadError.pathChanged
    }

    private func fetchOnCurrentPath(settings: UserSettings, current: RoutingSnapshot?, progress: @escaping Progress) async throws -> RoutingSnapshot? {
        let initial = try await settledPath()
        let region = settings.routing.region
        do {
            return try await download(region: region, current: current, path: initial, port: nil, progress: progress)
        } catch {
            try Task.checkCancellation()
            guard await path() == initial else { throw RoutingDownloadError.pathChanged }
            guard RoutingDownloadError.isConnectivityFailure(error) else { throw error }
            if initial == .vpn {
                try await Task.sleep(nanoseconds: 600_000_000)
                return try await download(region: region, current: current, path: initial, port: nil, progress: progress)
            }
        }
        guard await path() == .direct else { throw RoutingDownloadError.pathChanged }
        let candidates = cachedCandidates(from: settings)
        guard !candidates.isEmpty else { throw RoutingDownloadError.noCachedNode }
        await progress(.init(title: "直连未完成，正在准备缓存节点代理", fraction: nil))
        return try await AppProbeCore.shared.use {
            for (index, candidate) in candidates.enumerated() {
                try Task.checkCancellation()
                guard await path() == .direct else { throw RoutingDownloadError.pathChanged }
                do {
                    return try await proxied(region: region, current: current, candidate: candidate, progress: progress)
                } catch {
                    try Task.checkCancellation()
                    guard index + 1 < candidates.count, RoutingDownloadError.isConnectivityFailure(error) else { throw error }
                }
            }
            throw RoutingDownloadError.noCachedNode
        }
    }

    private func settledPath() async throws -> RoutingDownloadPath {
        for _ in 0..<20 {
            let current = await path()
            if current != .changing { return current }
            try await Task.sleep(nanoseconds: 500_000_000)
        }
        throw RoutingDownloadError.pathChanged
    }

    private struct Candidate {
        let endpoint: WARPEndpoint
        let settings: UserSettings
        let account: WARPAccount
    }

    private func cachedCandidates(from settings: UserSettings) -> [Candidate] {
        let order = [settings.tunnelProtocol] + WARPProtocol.allCases.filter { $0 != settings.tunnelProtocol }
        let now = Date()
        var groups: [[Candidate]] = []
        for kind in order {
            let config = settings.forProtocol(kind).connectionSettings
            guard let account = try? KeychainAccountStore().load(kind), let cache = try? NodeCacheStore().load(for: config),
                  cache.isValid(for: account, now: now, family: config.addressFamily, settings: config) else { continue }
            let recent = NodeMeasurementStore().load(for: cache)
            let ranked = CachedNodeChoice.rankedEndpoints(in: cache, measurements: recent)
            let confirmed = Set(ranked.filter { (recent[$0.id]?.latencyMS ?? 0) > 0 }.map(\.id))
            let nodes = ranked.filter { confirmed.contains($0.id) } + ranked.filter { !confirmed.contains($0.id) }
            groups.append(nodes.prefix(2).map { Candidate(endpoint: $0, settings: config, account: account) })
        }
        let first = groups.compactMap(\.first)
        let alternatives = groups.compactMap { $0.dropFirst().first }
        return Array((first + alternatives).prefix(4))
    }

    private func proxied(region: RoutingRegion, current: RoutingSnapshot?, candidate: Candidate, progress: @escaping Progress) async throws -> RoutingSnapshot? {
        let platform = CorePlatform(isExtension: false)
        let family = candidate.settings.addressFamily
        try platform.prepare(family: family)
        defer { platform.shutdown() }
        try CoreRuntime.setup(isExtension: false, family: family, mtu: candidate.settings.effectiveMTU)
        let port = try ProbePort()
        let config = try WARPConfiguration.render(endpoints: [candidate.endpoint], selected: candidate.endpoint,
            account: candidate.account, tunnel: false, family: family, settings: candidate.settings, routingDownloadPort: port.number)
        var error: NSError?
        guard let service = ClashNewService(platform, &error) else { throw error ?? RoutingDownloadError.noCachedNode }
        defer { try? service.close() }
        port.release()
        try service.start(config)
        return try await download(region: region, current: current, path: .direct, port: port.number, progress: progress)
    }

    private func download(region: RoutingRegion, current: RoutingSnapshot?, path expectedPath: RoutingDownloadPath,
        port: UInt16?, progress: @escaping Progress) async throws -> RoutingSnapshot? {
        let stage: LocalizedText = port != nil ? "通过缓存节点下载" : expectedPath == .vpn ? "通过 VPN 下载" : "直连下载"
        let transport = port != nil ? "cached node" : expectedPath == .vpn ? "TUN" : "direct"
        Diagnostics.record("rules check region=\(region.rawValue) transport=\(transport)", process: "app")
        for attempt in 0..<2 {
            try Task.checkCancellation()
            guard await path() == expectedPath else { throw RoutingDownloadError.pathChanged }
            await progress(.init(title: "\(stage) · 检查版本", fraction: nil))
            let manifestData = try await RoutingHTTP.get("manifest.json", limit: RoutingManifest.manifestMaxBytes,
                timeout: expectedPath == .direct && port == nil ? 8 : 16, proxyPort: port)
            let manifest = try RoutingManifest(data: manifestData, region: region)
            guard await path() == expectedPath else { throw RoutingDownloadError.pathChanged }
            guard current?.revision != manifest.revision else { return nil }
            let total = region.providers.reduce(0) { $0 + manifest.providers[$1.path]!.bytes }
            var assets: [String: Data] = [:]
            var received = 0
            do {
                for (index, provider) in region.providers.enumerated() {
                    try Task.checkCancellation()
                    guard await path() == expectedPath else { throw RoutingDownloadError.pathChanged }
                    let asset = manifest.providers[provider.path]!
                    let soFar = received
                    let title: LocalizedText = "\(stage) · \(index + 1)/\(region.providers.count) 个文件"
                    await progress(.init(title: title, fraction: Double(soFar) / Double(total)))
                    let payload = try await RoutingHTTP.get(provider.path, limit: asset.bytes,
                        timeout: expectedPath == .direct && port == nil ? 8 : 20, proxyPort: port) { bytes in
                            Task { await progress(.init(title: title, fraction: Double(soFar + bytes) / Double(total))) }
                        }
                    try asset.verify(payload)
                    assets[provider.path] = payload
                    received += payload.count
                }
                try Task.checkCancellation()
                guard await path() == expectedPath else { throw RoutingDownloadError.pathChanged }
                await progress(.init(title: "校验路由规则", fraction: 1))
                return try store.stage(region: region, manifestData: manifestData, assets: assets)
            } catch RoutingRulesError.assetMismatch where attempt == 0 {
                // The rules branch may have advanced between the manifest and file requests.
                continue
            }
        }
        throw RoutingRulesError.assetMismatch
    }
}

enum RoutingDownloadError: LocalizedError {
    case pathChanged, noCachedNode, proxyNotUsed, httpStatus(Int)

    static func isConnectivityFailure(_ error: Error) -> Bool {
        guard let error = error as? URLError else { return false }
        return [.timedOut, .cannotFindHost, .cannotConnectToHost, .dnsLookupFailed, .networkConnectionLost,
            .secureConnectionFailed].contains(error.code)
    }
    var errorDescription: String? {
        let text: LocalizedText
        switch self {
        case .pathChanged: text = "VPN 状态正在变化，稍后会再次检查规则。"
        case .noCachedNode: text = "直连失败，暂无有效缓存节点可用于下载。"
        case .proxyNotUsed: text = "规则下载未通过本地代理。"
        case .httpStatus(let status): text = "规则服务器返回 HTTP \(status)。"
        }
        return text.localized()
    }
}

/// A bounded, redirect-free HTTPS transfer with byte progress.
private final class RoutingHTTP: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let limit: Int
    private let requiresProxy: Bool
    private let progress: @Sendable (Int) -> Void
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data, Error>?
    private var task: URLSessionDataTask?
    private var cancelled = false
    // URLSession calls the response, data, metrics and completion delegates serially.
    private var payload = Data()
    private var failure: Error?
    private var usedProxy = false

    private init(limit: Int, requiresProxy: Bool, progress: @escaping @Sendable (Int) -> Void) {
        self.limit = limit; self.requiresProxy = requiresProxy; self.progress = progress
    }

    static func get(_ relativePath: String, limit: Int, timeout: TimeInterval, proxyPort: UInt16?,
        progress: @escaping @Sendable (Int) -> Void = { _ in }) async throws -> Data {
        let url = RoutingManifest.base.appendingPathComponent(relativePath)
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.waitsForConnectivity = false
        config.connectionProxyDictionary = [:]
        if let proxyPort {
            if #available(iOS 17.0, *) {
                var proxy = ProxyConfiguration(httpCONNECTProxy: .hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: proxyPort)!))
                proxy.allowFailover = false
                config.proxyConfigurations = [proxy]
            } else {
                config.connectionProxyDictionary = ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": Int(proxyPort),
                    "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": Int(proxyPort)]
            }
        }
        let transfer = RoutingHTTP(limit: limit, requiresProxy: proxyPort != nil, progress: progress)
        let session = URLSession(configuration: config, delegate: transfer, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: url)
        request.setValue("no-cache", forHTTPHeaderField: "Cache-Control")
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in transfer.start(request, session: session, continuation: continuation) }
        } onCancel: { transfer.cancel() }
    }

    private func start(_ request: URLRequest, session: URLSession, continuation: CheckedContinuation<Data, Error>) {
        lock.lock()
        guard !cancelled else { lock.unlock(); continuation.resume(throwing: CancellationError()); return }
        let task = session.dataTask(with: request)
        self.task = task
        self.continuation = continuation
        lock.unlock()
        task.resume()
    }

    private func cancel() {
        lock.lock()
        cancelled = true
        let task = task
        lock.unlock()
        task?.cancel()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard let response = response as? HTTPURLResponse, response.statusCode == 200 else {
            failure = RoutingDownloadError.httpStatus((response as? HTTPURLResponse)?.statusCode ?? 0)
            completionHandler(.cancel); return
        }
        guard response.expectedContentLength <= Int64(limit) else {
            failure = RoutingRulesError.assetMismatch
            completionHandler(.cancel); return
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard failure == nil else { return }
        guard data.count <= limit - payload.count else {
            failure = RoutingRulesError.assetMismatch
            dataTask.cancel(); return
        }
        payload.append(data)
        progress(payload.count)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        usedProxy = metrics.transactionMetrics.contains { $0.isProxyConnection }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        let continuation = self.continuation, cancelled = self.cancelled
        self.continuation = nil; self.task = nil
        lock.unlock()
        if cancelled { continuation?.resume(throwing: CancellationError()) }
        else if let error = failure ?? error { continuation?.resume(throwing: error) }
        else if requiresProxy && !usedProxy { continuation?.resume(throwing: RoutingDownloadError.proxyNotUsed) }
        else { continuation?.resume(returning: payload) }
    }
}

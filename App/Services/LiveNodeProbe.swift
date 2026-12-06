import Foundation

/// Measures a fresh HTTPS request through the system VPN.
enum LiveNodeProbe {
    struct Trace: Sendable {
        let milliseconds: Int
        let location: ConnectionLocation?
    }

    static func verify(settings: UserSettings, minimumTimeout: Int = 6) async throws -> Trace {
        let timeout = max(minimumTimeout, min(12, settings.probeTimeout))
        let primary = settings.doNotSetDNS ? "1.1.1.1" : "www.cloudflare.com"
        do { return try await trace(host: primary, timeout: timeout) }
        catch {
            try Task.checkCancellation()
            try await Task.sleep(nanoseconds: 400_000_000)
            return try await trace(host: "1.1.1.1", timeout: timeout)
        }
    }

    static func trace(host: String, timeout: Int) async throws -> Trace {
        let options = URLSessionConfiguration.ephemeral
        options.connectionProxyDictionary = [:]
        options.urlCredentialStorage = nil
        options.timeoutIntervalForResource = TimeInterval(timeout)
        let session = URLSession(configuration: options)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: URL(string: "https://\(host)/cdn-cgi/trace?dsvpn=\(UUID().uuidString)")!)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.timeoutInterval = TimeInterval(timeout)
        let started = ProcessInfo.processInfo.systemUptime
        let (data, response) = try await session.data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200, confirmsWARP(data) else {
            throw WARPError.message("所选节点未通过 WARP 连通验证。")
        }
        return Trace(milliseconds: max(1, Int((ProcessInfo.processInfo.systemUptime - started) * 1000)),
                     location: ConnectionLocation(trace: data))
    }

    static func confirmsWARP(_ data: Data) -> Bool {
        let lines = String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline).filter { $0.hasPrefix("warp=") }
        return lines == ["warp=on"] || lines == ["warp=plus"]
    }
}

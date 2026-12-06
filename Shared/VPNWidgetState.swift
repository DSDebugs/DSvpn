import Foundation
import WidgetKit

enum VPNWidgetAction: String {
    case connect, disconnect

    init?(url: URL) {
        guard let token = VPNWidgetState.linkToken,
              let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              parts.scheme == "trashvpn", let host = parts.host,
              parts.queryItems == [URLQueryItem(name: "widget", value: token)] else { return nil }
        self.init(rawValue: host)
    }

    var url: URL? {
        var parts = URLComponents()
        parts.scheme = "trashvpn"
        guard let token = VPNWidgetState.linkToken else {
            parts.host = "home"
            return parts.url
        }
        parts.host = rawValue
        parts.queryItems = [URLQueryItem(name: "widget", value: token)]
        return parts.url
    }
}

enum VPNWidgetState {
    static let group = "group.com.leo.TrashVPN"
    static let kind = "TrashVPNConnection"
    private static let verifiedFilename = "widget-verified-session"
    private static var directory: URL? { FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) }
    private static var linkTokenURL: URL? { directory?.appendingPathComponent("widget-link-token") }

    static var linkToken: String? {
        guard let url = linkTokenURL, let value = try? String(contentsOf: url, encoding: .utf8),
              UUID(uuidString: value) != nil else { return nil }
        return value
    }

    static func prepareLink() {
        // A custom URL scheme is public. Only links made by this installation's widget may switch the VPN.
        guard linkToken == nil, let url = linkTokenURL else { return }
        do {
            try Data(UUID().uuidString.utf8).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            reload()
        } catch { return }
    }

    static func isConnected(in directory: URL? = directory) -> Bool {
        // Decode only the session ID. The rest of the runtime configuration belongs to the tunnel.
        struct RuntimeSession: Decodable { let sessionID: UUID }
        guard let directory, let active = try? Data(contentsOf: directory.appendingPathComponent("active-tunnel.json")),
              let runtime = try? JSONDecoder().decode(RuntimeSession.self, from: active),
              let verified = try? String(contentsOf: directory.appendingPathComponent(verifiedFilename), encoding: .utf8) else { return false }
        return UUID(uuidString: verified) == runtime.sessionID
    }

    static func setVerifiedSession(_ session: UUID?) {
        guard let directory else { return }
        let url = directory.appendingPathComponent(verifiedFilename)
        let previous = try? String(contentsOf: url, encoding: .utf8)
        guard previous != session?.uuidString else { return }
        if let session {
            do {
                try Data(session.uuidString.utf8).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            } catch { return }
        } else {
            try? FileManager.default.removeItem(at: url)
        }
        reload()
    }

    static func reload() { WidgetCenter.shared.reloadTimelines(ofKind: kind) }
}

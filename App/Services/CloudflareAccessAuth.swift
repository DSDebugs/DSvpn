import AuthenticationServices
import Foundation
import UIKit

/// Native iOS `ASWebAuthenticationSession` wrapper for Cloudflare Zero Trust WARP email login.
/// Opens `https://<team>.cloudflareaccess.com/warp` so the user authenticates directly with Cloudflare
/// without the app ever handling their password.
@MainActor
final class CloudflareAccessAuth: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?

    nonisolated static func normalizedTeamName(_ raw: String) -> String {
        var cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let range = cleaned.range(of: "://") {
            cleaned = String(cleaned[range.upperBound...])
        }
        if let slash = cleaned.firstIndex(of: "/") {
            cleaned = String(cleaned[..<slash])
        }
        if cleaned.hasSuffix(".cloudflareaccess.com") {
            cleaned = String(cleaned.dropLast(".cloudflareaccess.com".count))
        }
        return cleaned.trimmingCharacters(in: CharacterSet(charactersIn: "."))
    }

    nonisolated static func isValidTeamName(_ team: String) -> Bool {
        guard !team.isEmpty, team.count <= 63 else { return false }
        return team.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
            && !team.hasPrefix("-") && !team.hasSuffix("-")
    }

    /// Extracts a Cloudflare Access JWT from either a raw JWT string (`eyJ...`),
    /// a `com.cloudflare.warp://...token=...` callback URL, or an HTML meta refresh snippet.
    nonisolated static func extractJWT(from raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let range = trimmed.range(of: "token=") {
            let tail = String(trimmed[range.upperBound...])
            let token = tail.split(whereSeparator: { $0 == "&" || $0 == "\"" || $0 == "'" || $0.isWhitespace }).first.map(String.init) ?? ""
            if token.split(separator: ".").count == 3, token.count >= 40 { return token }
        }
        if trimmed.split(separator: ".").count == 3, trimmed.count >= 40,
           trimmed.allSatisfy({ $0.isASCII && !$0.isWhitespace }) {
            return trimmed
        }
        return nil
    }

    func authenticate(teamName rawTeam: String) async throws -> (team: String, jwt: String) {
        let team = Self.normalizedTeamName(rawTeam)
        guard Self.isValidTeamName(team) else {
            throw WARPError.message("团队名称格式无效，请输入 Cloudflare Zero Trust 团队名（例如 my-team）。")
        }
        guard let url = URL(string: "https://\(team).cloudflareaccess.com/warp") else {
            throw WARPError.message("无法构建 Cloudflare 登录地址。")
        }
        return try await withCheckedThrowingContinuation { continuation in
            let auth = ASWebAuthenticationSession(url: url, callbackURLScheme: "com.cloudflare.warp") { [weak self] callbackURL, error in
                self?.session = nil
                if let error = error as? ASWebAuthenticationSessionError, error.code == .canceledLogin {
                    continuation.resume(throwing: WARPError.message("已取消 Cloudflare 登录。"))
                    return
                }
                if let error {
                    continuation.resume(throwing: WARPError.message("Cloudflare 网页登录未完成：\(error.localizedDescription)"))
                    return
                }
                guard let callbackURL, let jwt = Self.extractJWT(from: callbackURL.absoluteString) else {
                    continuation.resume(throwing: WARPError.message("未获取到登录令牌，请重试或使用下方「粘贴令牌」完成绑定。"))
                    return
                }
                continuation.resume(returning: (team, jwt))
            }
            auth.presentationContextProvider = self
            auth.prefersEphemeralWebBrowserSession = false
            self.session = auth
            if !auth.start() {
                self.session = nil
                continuation.resume(throwing: WARPError.message("无法启动系统安全浏览器，请稍后重试。"))
            }
        }
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first(where: \.isKeyWindow)
            ?? UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .first?.windows.first
            ?? ASPresentationAnchor()
    }
}

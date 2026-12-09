import CryptoKit
import Foundation
import Network

protocol WARPRegistering: Sendable {
    func ensureRegistered(kind: WARPProtocol, existing: WARPAccount?,
        checkpoint: @escaping @Sendable (WARPAccount) throws -> Void,
        progress: @escaping @Sendable (PreparationProgress) async -> Void) async throws -> WARPAccount
}

extension WARPRegistering {
    func ensureRegistered(kind: WARPProtocol, existing: WARPAccount?, checkpoint: @escaping @Sendable (WARPAccount) throws -> Void) async throws -> WARPAccount {
        try await ensureRegistered(kind: kind, existing: existing, checkpoint: checkpoint, progress: { _ in })
    }
}

struct WARPRegistration: WARPRegistering {
    private static let baseURL = URL(string: "https://api.cloudflareclient.com/v0a4005/reg")!

    private static let sharedSession: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 20
        configuration.timeoutIntervalForResource = 90
        configuration.waitsForConnectivity = true
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: configuration)
    }()

    let session: URLSession
    init(session: URLSession? = nil) {
        self.session = session ?? Self.sharedSession
    }

    func ensureRegistered(kind: WARPProtocol, existing: WARPAccount?,
        checkpoint: @escaping @Sendable (WARPAccount) throws -> Void,
        progress: @escaping @Sendable (PreparationProgress) async -> Void = { _ in }) async throws -> WARPAccount {
        guard existing == nil || existing?.kind == kind else { throw WARPError.message("注册协议不匹配。") }
        if let existing, existing.isRegistered {
            await progress(.init(stage: .registered, fraction: PreparationProgress.registrationMilestone, title: "注册身份已就绪", detail: "复用已注册的 \(kind.label) 身份"))
            return existing
        }
        return try await registerDevice(kind: kind, existing: existing, checkpoint: checkpoint, progress: progress)
    }

    // MARK: - Personal Account Enrollment (Zero Trust / WARP+ / Manual Import)

    /// Enrolls this device into the user's Cloudflare Zero Trust (Teams) organization
    /// using the short-lived `CF-Access-Jwt-Assertion` obtained via official browser login.
    func registerZeroTrust(teamName: String, jwtToken: String, kind: WARPProtocol = .awg) async throws -> WARPAccount {
        let cleanTeam = teamName.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanJWT = jwtToken.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanTeam.isEmpty, cleanJWT.split(separator: ".").count == 3 else {
            throw WARPError.message("Zero Trust 登录令牌无效，请重新登录。")
        }
        var account = WARPAccount.make(kind: kind, origin: .zeroTrust)
        account.teamName = cleanTeam
        account.accountLabel = cleanTeam

        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let payload: [String: Any] = [
            "key": account.publicKey,
            "tos": iso.string(from: Date()),
            "model": "iOS",
            "name": "DSVPN"
        ]
        let regData = try await request(
            url: Self.baseURL,
            method: "POST",
            token: nil,
            payload: payload,
            extraHeaders: ["CF-Access-Jwt-Assertion": cleanJWT]
        )
        account = try Self.apply(regData, to: account, requireIdentity: true)
        account.state = .enrolling

        let patchData = try await request(
            url: Self.baseURL.appendingPathComponent(account.id),
            method: "PATCH",
            token: account.token,
            payload: ["warp_enabled": true]
        )
        account = try Self.apply(patchData, to: account, requireIdentity: false)
        try Self.validateRegistered(account)
        account.state = .registered
        account.origin = .zeroTrust
        account.teamName = cleanTeam
        account.accountLabel = cleanTeam
        return account
    }

    /// Registers a dedicated device identity and binds the user's official WARP+ License Key.
    func registerWarpPlus(licenseKey rawKey: String, kind: WARPProtocol = .awg) async throws -> WARPAccount {
        let license = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard license.count >= 20, license.count <= 36,
              license.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }) else {
            throw WARPError.message("WARP+ 密钥格式无效，请输入官方 26 位密钥（如 XXXXXXXX-XXXXXXXX-XXXXXXXX）。")
        }
        var account = WARPAccount.make(kind: kind, origin: .warpPlus)
        let regData = try await request(url: Self.baseURL, method: "POST", token: nil, payload: ["key": account.publicKey])
        account = try Self.apply(regData, to: account, requireIdentity: true)
        account.state = .enrolling

        let accountURL = Self.baseURL.appendingPathComponent(account.id).appendingPathComponent("account")
        _ = try await request(url: accountURL, method: "PUT", token: account.token, payload: ["license": license])

        let patchData = try await request(
            url: Self.baseURL.appendingPathComponent(account.id),
            method: "PATCH",
            token: account.token,
            payload: ["warp_enabled": true]
        )
        account = try Self.apply(patchData, to: account, requireIdentity: false)
        try Self.validateRegistered(account)
        account.state = .registered
        account.origin = .warpPlus
        account.licenseKey = license
        account.accountLabel = Self.maskLicenseKey(license)
        return account
    }

    /// Imports an existing WireGuard / WARP credential manually without contacting Cloudflare's registration API.
    static func importManualAccount(
        privateKey rawPrivateKey: String,
        ipv4 rawIPv4: String = "172.16.0.2",
        ipv6 rawIPv6: String = "",
        reservedText rawReserved: String = "",
        peerPublicKey rawPeerKey: String = "",
        label rawLabel: String = "",
        kind: WARPProtocol = .awg
    ) throws -> WARPAccount {
        let privStr = rawPrivateKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let privData = Data(base64Encoded: privStr), privData.count == 32,
              let privKey = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privData) else {
            throw WARPError.message("私钥格式无效，请输入有效的 32 字节 Base64 WireGuard 私钥。")
        }
        let cleanV4 = rawIPv4.trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: "/").first ?? ""
        let ipv4 = cleanV4.isEmpty ? "172.16.0.2" : cleanV4
        guard IPv4Address(ipv4) != nil else {
            throw WARPError.message("IPv4 地址格式无效（例如 172.16.0.2）。")
        }
        let cleanV6 = rawIPv6.trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: "/").first ?? ""
        let ipv6 = cleanV6.isEmpty ? WARPConfiguration.defaultTunnelIPv6 : cleanV6
        guard IPv6Address(ipv6) != nil else {
            throw WARPError.message("IPv6 地址格式无效。")
        }
        let cleanPeer = rawPeerKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let peerPublicKey = cleanPeer.isEmpty ? WARPConfiguration.peerKey : cleanPeer
        guard let peerData = Data(base64Encoded: peerPublicKey), peerData.count == 32 else {
            throw WARPError.message("对端公钥格式无效，留空将使用 Cloudflare 默认公钥。")
        }
        let reserved = try parseReserved(rawReserved)
        let label = rawLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        return WARPAccount(
            kind: kind,
            id: "manual-\(UUID().uuidString.prefix(8))",
            token: "",
            privateKey: privStr,
            publicKey: privKey.publicKey.rawRepresentation.base64EncodedString(),
            peerPublicKey: peerPublicKey,
            ipv4: ipv4,
            ipv6: ipv6,
            reserved: reserved,
            endpoints: [],
            state: .registered,
            createdAt: Date(),
            origin: .imported,
            accountLabel: label.isEmpty ? "自定义凭证" : label
        )
    }

    /// Revokes a registered device on Cloudflare's backend to free up a device seat.
    func revokeDevice(_ account: WARPAccount) async throws {
        guard !account.id.isEmpty, !account.token.isEmpty else { return }
        _ = try await request(
            url: Self.baseURL.appendingPathComponent(account.id),
            method: "DELETE",
            token: account.token,
            payload: nil
        )
    }

    static func parseReserved(_ raw: String) throws -> [UInt8] {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return [] }
        let parts = trimmed
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .split(whereSeparator: { $0 == "," || $0 == "，" || $0.isWhitespace })
        if parts.count == 3, parts.allSatisfy({ UInt8($0) != nil }) {
            return parts.compactMap { UInt8($0) }
        }
        if let decoded = Data(base64Encoded: trimmed), decoded.count == 3 {
            return Array(decoded)
        }
        throw WARPError.message("Reserved / Client ID 格式无效，请留空或填写 3 个 0–255 数字（如 12,34,56）或 4 位 Base64。")
    }

    static func maskLicenseKey(_ key: String) -> String {
        guard key.count >= 10 else { return key }
        return "\(key.prefix(4))-****-\(key.suffix(4))"
    }

    private static func validateRegistered(_ account: WARPAccount) throws {
        guard !account.peerPublicKey.isEmpty, !account.ipv4.isEmpty else {
            throw WARPError.message("Cloudflare 返回的节点身份不完整，注册未完成。")
        }
        let validPeer = Data(base64Encoded: account.peerPublicKey)?.count == 32
        guard validPeer, IPv4Address(account.ipv4) != nil else {
            throw WARPError.message("Cloudflare 未返回有效的 \(account.kind.label) 对端身份，注册尚未完成。")
        }
    }

    // MARK: - Anonymous Device Registration (Default Auto Mode)

    private func registerDevice(kind: WARPProtocol, existing: WARPAccount?,
        checkpoint: @escaping @Sendable (WARPAccount) throws -> Void,
        progress: @escaping @Sendable (PreparationProgress) async -> Void) async throws -> WARPAccount {
        if let existing, existing.hasDeviceRegistration { return existing }
        await progress(.init(stage: .credentials, fraction: 0.06, title: existing == nil ? "生成本机密钥" : "恢复未完成的注册", detail: "密钥只保存在本机共享钥匙串"))
        var account = existing ?? .make(kind: kind)
        guard account.kind == kind else { throw WARPError.message("注册协议不匹配。") }
        try checkpoint(account)
        if account.state == .created {
            try Task.checkCancellation()
            let payload: [String: Any] = ["key": account.publicKey]
            await progress(.init(stage: .registering, fraction: 0.12, title: "向 Cloudflare 创建注册", detail: "正在提交 \(kind.label) 设备公钥"))
            let response = try await request(url: Self.baseURL, method: "POST", token: nil, payload: payload)
            account = try Self.apply(response, to: account, requireIdentity: true)
            account.state = .enrolling
            try checkpoint(account)
        }
        try Task.checkCancellation()
        await progress(.init(stage: .enrolling, fraction: 0.18, title: "激活隧道身份", detail: "正在启用 WireGuard 设备身份"))
        let response = try await request(url: Self.baseURL.appendingPathComponent(account.id), method: "PATCH",
            token: account.token, payload: ["warp_enabled": true])
        account = try Self.apply(response, to: account, requireIdentity: false)
        await progress(.init(stage: .validating, fraction: 0.22, title: "校验注册结果", detail: "检查分配地址、对端公钥与设备身份"))
        try Self.validateRegistered(account)
        account.state = .registered
        try checkpoint(account)
        await progress(.init(stage: .registered, fraction: PreparationProgress.registrationMilestone, title: "注册完成", detail: "身份已安全保存，开始准备优选"))
        return account
    }

    private func request(
        url: URL,
        method: String,
        token: String?,
        payload: [String: Any]?,
        extraHeaders: [String: String] = [:]
    ) async throws -> Data {
        var request = URLRequest(url: url)
        request.httpMethod = method
        if let payload {
            request.httpBody = try JSONSerialization.data(withJSONObject: payload)
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        request.setValue("okhttp/3.12.1", forHTTPHeaderField: "User-Agent")
        request.setValue("a-6.11-2223", forHTTPHeaderField: "CF-Client-Version")
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        for (k, v) in extraHeaders { request.setValue(v, forHTTPHeaderField: k) }
        do {
            let (data, response) = try await session.data(for: request)
            guard let response = response as? HTTPURLResponse else { throw WARPError.message("注册服务响应无效。") }
            guard (200..<300).contains(response.statusCode) else {
                if response.statusCode == 401 || response.statusCode == 403 {
                    throw WARPError.message("身份验证失败或令牌已过期（HTTP \(response.statusCode)），请重新登录或检查密钥。")
                }
                if response.statusCode == 409 {
                    throw WARPError.message("密钥或设备数量已达上限（HTTP 409），请先清理闲置设备后重试。")
                }
                if response.statusCode == 429 { throw WARPError.message("Cloudflare 暂时限制注册频率，请稍后重试。已保存的身份不会丢失。") }
                throw WARPError.message("Cloudflare 请求失败（HTTP \(response.statusCode)）。请稍后重试。")
            }
            guard data.count <= 128 * 1024 else { throw WARPError.message("注册服务响应过大。") }
            return data
        } catch {
            if Task.isCancelled { throw CancellationError() }
            throw error
        }
    }

    static func apply(_ data: Data, to existing: WARPAccount, requireIdentity: Bool) throws -> WARPAccount {
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw WARPError.message("Cloudflare 注册响应无法解析。")
        }
        let object = root["result"] as? [String: Any] ?? root
        var account = existing
        if let id = object["id"] as? String, !id.isEmpty { account.id = id }
        if let token = object["token"] as? String, !token.isEmpty { account.token = token }
        if requireIdentity && (account.id.isEmpty || account.token.isEmpty) {
            throw WARPError.message("Cloudflare 未返回完整注册身份。")
        }
        if let clientID = object["client_id"] as? String, let bytes = Data(base64Encoded: clientID), bytes.count == 3 {
            account.reserved = Array(bytes)
        }
        if let config = object["config"] as? [String: Any] {
            if let interface = config["interface"] as? [String: Any], let addresses = interface["addresses"] as? [String: Any] {
                if let v4 = addresses["v4"] as? String { account.ipv4 = v4.components(separatedBy: "/")[0] }
                if let v6 = addresses["v6"] as? String { account.ipv6 = v6.components(separatedBy: "/")[0] }
            }
            if let peer = (config["peers"] as? [[String: Any]])?.first {
                if let key = peer["public_key"] as? String, !key.isEmpty { account.peerPublicKey = key }
                if let endpoint = peer["endpoint"] as? [String: Any] {
                    let parsed = ["v4", "v6"].compactMap { key -> WARPEndpoint? in
                        guard let address = endpoint[key] as? String else { return nil }
                        return WARPEndpoint.parse(address, kind: account.kind)
                    }
                    if !parsed.isEmpty { account.endpoints = parsed }
                }
            }
        }
        return account
    }
}

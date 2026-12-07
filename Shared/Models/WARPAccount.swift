import CryptoKit
import Foundation
import Network
import Security

struct WARPAccount: Codable, Equatable, Sendable {
    enum State: String, Codable { case created, enrolling, registered }

    private(set) var kind: WARPProtocol
    var id: String
    var token: String
    let privateKey: String
    let publicKey: String
    var peerPublicKey: String
    var ipv4: String
    var ipv6: String
    var reserved: [UInt8]
    var endpoints: [WARPEndpoint]
    var state: State
    let createdAt: Date

    var fingerprint: String {
        let value = "\(kind.rawValue):\(id):\(publicKey)"
        return SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }
    var hasDeviceRegistration: Bool {
        state == .registered && !id.isEmpty && !token.isEmpty && !peerPublicKey.isEmpty && !ipv4.isEmpty
    }
    var isRegistered: Bool { hasDeviceRegistration }

    static func make(kind: WARPProtocol, now: Date = Date()) -> WARPAccount {
        let key = Curve25519.KeyAgreement.PrivateKey()
        return WARPAccount(kind: kind, id: "", token: "",
            privateKey: key.rawRepresentation.base64EncodedString(),
            publicKey: key.publicKey.rawRepresentation.base64EncodedString(),
            peerPublicKey: "", ipv4: "", ipv6: "", reserved: [], endpoints: [], state: .created, createdAt: now)
    }

    /// Clones a registered Cloudflare WARP device identity for the sibling protocol (AWG <-> WG)
    /// so both protocols share one registration without redundant API calls or 429 rate-limits.
    func cloned(for newKind: WARPProtocol) -> WARPAccount {
        var copy = self
        copy.kind = newKind
        copy.endpoints = []
        return copy
    }
}

protocol AccountStoring: Sendable {
    func load(_ kind: WARPProtocol) throws -> WARPAccount?
    func save(_ account: WARPAccount) throws
}

struct KeychainAccountStore: AccountStoring {
    private func keychainQuery(_ kind: WARPProtocol) -> [String: Any]? {
        guard let group = AppIdentity.effectiveKeychainGroup else { return nil }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: AppIdentity.keychainService,
            kSecAttrAccount as String: kind.rawValue,
            kSecAttrAccessGroup as String: group
        ]
    }

    private func fallbackDirectory() throws -> URL {
        let dir = try WARPConfiguration.container().appendingPathComponent("warp-accounts", isDirectory: true)
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication, .posixPermissions: 0o700]
        )
        return dir
    }

    private func fallbackURL(_ kind: WARPProtocol) throws -> URL {
        try fallbackDirectory().appendingPathComponent("\(kind.rawValue).json")
    }

    private func loadFromFallback(_ kind: WARPProtocol) throws -> WARPAccount? {
        let url = try fallbackURL(kind)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let data = try Data(contentsOf: url)
        let account = try JSONDecoder().decode(WARPAccount.self, from: data)
        guard account.kind == kind else { throw WARPError.message("注册身份的协议不匹配。") }
        return account
    }

    private func saveToFallback(_ account: WARPAccount) throws {
        let url = try fallbackURL(account.kind)
        let data = try JSONEncoder().encode(account)
        try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    func load(_ kind: WARPProtocol) throws -> WARPAccount? {
        if var request = keychainQuery(kind) {
            request[kSecReturnData as String] = true
            request[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let status = SecItemCopyMatching(request as CFDictionary, &item)
            if status == errSecSuccess, let data = item as? Data {
                let account = try JSONDecoder().decode(WARPAccount.self, from: data)
                guard account.kind == kind else { throw WARPError.message("注册身份的协议不匹配。") }
                return account
            }
            if status != errSecItemNotFound && status != errSecMissingEntitlement {
                throw WARPError.message("无法读取注册身份（钥匙串 \(status)）。")
            }
        }
        return try loadFromFallback(kind)
    }

    func save(_ account: WARPAccount) throws {
        let encoded = try JSONEncoder().encode(account)
        if let request = keychainQuery(account.kind) {
            let attributes: [String: Any] = [
                kSecValueData as String: encoded,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            ]
            var status = SecItemUpdate(request as CFDictionary, attributes as CFDictionary)
            if status == errSecItemNotFound {
                status = SecItemAdd(request.merging(attributes, uniquingKeysWith: { _, new in new }) as CFDictionary, nil)
            }
            if status == errSecSuccess {
                // Keep fallback clean if keychain succeeded.
                if let url = try? fallbackURL(account.kind) { try? FileManager.default.removeItem(at: url) }
                return
            }
            if status != errSecMissingEntitlement {
                throw WARPError.message("无法保存注册身份（钥匙串 \(status)）。")
            }
        }
        // Self-signed IPA without matching keychain-access-groups: persist safely in App Group container.
        try saveToFallback(account)
    }

    func deleteAll() throws {
        for kind in WARPProtocol.allCases {
            if let request = keychainQuery(kind) {
                let status = SecItemDelete(request as CFDictionary)
                if status != errSecSuccess && status != errSecItemNotFound && status != errSecMissingEntitlement {
                    throw WARPError.message("无法清除注册身份（钥匙串 \(status)）。")
                }
            }
        }
        if let dir = try? WARPConfiguration.container().appendingPathComponent("warp-accounts", isDirectory: true) {
            try? FileManager.default.removeItem(at: dir)
        }
    }
}

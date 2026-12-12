import Foundation
import os
import Security

enum SecretStoreError: Error, Equatable, LocalizedError {
    case keychainStatus(OSStatus)
    case encodingFailed

    var errorDescription: String? {
        switch self {
        case .keychainStatus(let status):
            return "钥匙串访问失败 (OSStatus \(status))"
        case .encodingFailed:
            return "凭据编码失败"
        }
    }
}

/// Injectable secret storage abstraction so CI simulator tests (without Keychain Sharing
/// entitlements) can run against `InMemorySecretStore` while production uses Keychain
/// with an App Group protected fallback for p12 re-signed builds.
protocol SecretStoring: Sendable {
    func readSecret(account: String) throws -> Data?
    func writeSecret(_ data: Data, account: String) throws
    func deleteSecret(account: String) throws
}

final class InMemorySecretStore: SecretStoring, @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock<[String: Data]>(initialState: [:])

    func readSecret(account: String) throws -> Data? {
        lock.withLock { $0[account] }
    }

    func writeSecret(_ data: Data, account: String) throws {
        lock.withLock { $0[account] = data }
    }

    func deleteSecret(account: String) throws {
        lock.withLock { _ = $0.removeValue(forKey: account) }
    }
}

struct KeychainSecretStore: SecretStoring {
    let service: String
    let fallbackDirectory: URL?

    private struct StoredSecretEnvelope: Codable {
        var updatedAt: TimeInterval
        var payload: Data
    }

    static func defaultFallbackDirectory() -> URL {
        let base = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: AppIdentity.effectiveAppGroup)
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return base.appendingPathComponent(".dsvpn-secrets", isDirectory: true)
    }

    init(
        service: String = "\(AppIdentity.effectiveBundleID).secrets.v1",
        fallbackDirectory: URL? = KeychainSecretStore.defaultFallbackDirectory()
    ) {
        self.service = service
        self.fallbackDirectory = fallbackDirectory
    }

    func readSecret(account: String) throws -> Data? {
        var kcFatalStatus: OSStatus?
        var kcEnvelope: StoredSecretEnvelope?

        if let group = AppIdentity.effectiveKeychainGroup {
            let (env, status) = readFromKeychain(account: account, accessGroup: group)
            if let env {
                kcEnvelope = env
            } else if isUnexpectedKeychainError(status) {
                kcFatalStatus = status
            }
        }

        if kcEnvelope == nil {
            let (env, status) = readFromKeychain(account: account, accessGroup: nil)
            if let env {
                kcEnvelope = env
            } else if kcFatalStatus == nil && isUnexpectedKeychainError(status) {
                kcFatalStatus = status
            }
        }

        let fallbackEnvelope = try? readFromFallback(account: account)

        if let kc = kcEnvelope, let fb = fallbackEnvelope {
            if fb.updatedAt > kc.updatedAt {
                return fb.payload
            }
            return kc.payload
        }
        if let kc = kcEnvelope {
            return kc.payload
        }
        if let fb = fallbackEnvelope {
            return fb.payload
        }
        if let status = kcFatalStatus, fallbackDirectory == nil {
            throw SecretStoreError.keychainStatus(status)
        }
        return nil
    }

    func writeSecret(_ data: Data, account: String) throws {
        let envelope = StoredSecretEnvelope(updatedAt: Date().timeIntervalSince1970, payload: data)
        let encoded = try JSONEncoder().encode(envelope)

        var lastKeychainStatus: OSStatus?
        var keychainSucceeded = false

        if let group = AppIdentity.effectiveKeychainGroup {
            let status = writeToKeychain(encoded, account: account, accessGroup: group)
            if status == errSecSuccess {
                keychainSucceeded = true
            } else {
                lastKeychainStatus = status
            }
        }

        if !keychainSucceeded {
            let status = writeToKeychain(encoded, account: account, accessGroup: nil)
            if status == errSecSuccess {
                keychainSucceeded = true
            } else if lastKeychainStatus == nil {
                lastKeychainStatus = status
            }
        }

        if keychainSucceeded {
            // Mirror to protected App Group container so p12 Team ID rotation / extension locks never lose secrets.
            try? writeToFallback(encoded, account: account)
            return
        }

        // p12 re-signed builds often lack matching Keychain Sharing entitlements (-34018);
        // persist safely in the shared App Group container instead of failing.
        if fallbackDirectory != nil {
            try writeToFallback(encoded, account: account)
            return
        }

        throw SecretStoreError.keychainStatus(lastKeychainStatus ?? errSecParam)
    }

    func deleteSecret(account: String) throws {
        var fatalStatus: OSStatus?

        if let group = AppIdentity.effectiveKeychainGroup {
            let status = SecItemDelete(baseQuery(account: account, accessGroup: group) as CFDictionary)
            if status != errSecSuccess && isUnexpectedKeychainError(status) {
                fatalStatus = status
            }
        }

        let localStatus = SecItemDelete(baseQuery(account: account, accessGroup: nil) as CFDictionary)
        if localStatus != errSecSuccess && isUnexpectedKeychainError(localStatus) && fatalStatus == nil {
            fatalStatus = localStatus
        }

        if let url = fallbackFileURL(account: account) {
            let lurl = fallbackLockURL(account: account)
            if let lurl {
                try? CrossProcessFileLock.withRMWLock(at: lurl) {
                    try? FileManager.default.removeItem(at: url)
                }
            } else {
                try? FileManager.default.removeItem(at: url)
            }
        }

        if let status = fatalStatus, fallbackDirectory == nil {
            throw SecretStoreError.keychainStatus(status)
        }
    }

    // MARK: - Keychain Helpers

    private func baseQuery(account: String, accessGroup: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    private func readFromKeychain(account: String, accessGroup: String?) -> (StoredSecretEnvelope?, OSStatus) {
        var query = baseQuery(account: account, accessGroup: accessGroup)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            return (nil, status)
        }
        return (Self.decodeEnvelope(data), status)
    }

    private func writeToKeychain(_ encoded: Data, account: String, accessGroup: String?) -> OSStatus {
        let query = baseQuery(account: account, accessGroup: accessGroup)
        let updateAttributes: [String: Any] = [
            kSecValueData as String: encoded,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return errSecSuccess
        }
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = encoded
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            return SecItemAdd(addQuery as CFDictionary, nil)
        }
        return updateStatus
    }

    private func isUnexpectedKeychainError(_ status: OSStatus) -> Bool {
        status != errSecItemNotFound
            && status != errSecMissingEntitlement
            && status != errSecInteractionNotAllowed
    }

    private static func decodeEnvelope(_ data: Data) -> StoredSecretEnvelope {
        if let env = try? JSONDecoder().decode(StoredSecretEnvelope.self, from: data) {
            return env
        }
        return StoredSecretEnvelope(updatedAt: 0, payload: data)
    }

    // MARK: - App Group Fallback Helpers

    private func sanitizedFilename(for account: String) -> String {
        let safe = account.map { ch -> Character in
            if ch.isASCII && (ch.isLetter || ch.isNumber || ch == "." || ch == "_" || ch == "-") {
                return ch
            }
            return "_"
        }
        return String(safe)
    }

    private func ensureFallbackDirectory() throws -> URL? {
        guard let dir = fallbackDirectory else { return nil }
        do {
            try FileManager.default.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [
                    .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication,
                    .posixPermissions: 0o700,
                ]
            )
        } catch {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        return dir
    }

    private func fallbackFileURL(account: String) -> URL? {
        fallbackDirectory?.appendingPathComponent("\(sanitizedFilename(for: account)).sec")
    }

    private func fallbackLockURL(account: String) -> URL? {
        fallbackDirectory?.appendingPathComponent(".\(sanitizedFilename(for: account)).lock")
    }

    private func readFromFallback(account: String) throws -> StoredSecretEnvelope? {
        guard let url = fallbackFileURL(account: account),
              FileManager.default.fileExists(atPath: url.path) else {
            return nil
        }
        let data = try Data(contentsOf: url)
        return Self.decodeEnvelope(data)
    }

    private func writeToFallback(_ encoded: Data, account: String) throws {
        guard let _ = try ensureFallbackDirectory(),
              let url = fallbackFileURL(account: account),
              let lurl = fallbackLockURL(account: account) else {
            return
        }
        try CrossProcessFileLock.withRMWLock(at: lurl) {
            do {
                try encoded.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            } catch {
                try encoded.write(to: url, options: .atomic)
            }
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        }
    }
}

import Foundation
import os
import Security

enum SecretStoreError: Error, Equatable {
    case keychainStatus(OSStatus)
    case encodingFailed
}

/// Injectable secret storage abstraction so CI simulator tests (without Keychain Sharing
/// entitlements) can run against `InMemorySecretStore` while production uses Keychain.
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

    init(service: String = "\(AppIdentity.effectiveBundleID).secrets.v1") {
        self.service = service
    }

    func readSecret(account: String) throws -> Data? {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw SecretStoreError.keychainStatus(status)
        }
        return item as? Data
    }

    func writeSecret(_ data: Data, account: String) throws {
        let query = baseQuery(account: account)
        let updateAttributes: [String: Any] = [kSecValueData as String: data]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw SecretStoreError.keychainStatus(addStatus)
            }
            return
        }
        throw SecretStoreError.keychainStatus(updateStatus)
    }

    func deleteSecret(account: String) throws {
        let status = SecItemDelete(baseQuery(account: account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SecretStoreError.keychainStatus(status)
        }
    }

    private func baseQuery(account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let group = AppIdentity.effectiveKeychainGroup {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }
}

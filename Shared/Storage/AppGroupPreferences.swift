import Foundation

/// App Group JSON-backed key-value store for user preferences that must survive
/// p12 Bundle ID resigning (where sandbox `UserDefaults.standard` is wiped).
/// Transparently migrates legacy keys from `UserDefaults.standard` on first read,
/// reloads on external modification (`mtime`), and performs lock-protected read-modify-write.
final class AppGroupPreferences: @unchecked Sendable {
    static let shared = AppGroupPreferences()

    private let lock = NSLock()
    private let filename = "app-preferences.json"
    private let lockFilename = ".app-preferences.lock"
    private static let writeOptions: Data.WritingOptions = [.atomic, .completeFileProtectionUntilFirstUserAuthentication]
    private struct FileFingerprint: Equatable {
        let inode: UInt64?
        let size: Int?
        let modDate: Date?
    }
    private var cache: [String: String]?
    private var cachedFingerprint: FileFingerprint?

    private func fileURL() throws -> URL {
        try WARPConfiguration.container().appendingPathComponent(filename)
    }

    private func lockURL() throws -> URL {
        try WARPConfiguration.container().appendingPathComponent(lockFilename)
    }

    private func diskFingerprint(at url: URL) -> FileFingerprint? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path) else { return nil }
        return FileFingerprint(
            inode: (attrs[.systemFileNumber] as? NSNumber)?.uint64Value,
            size: (attrs[.size] as? NSNumber)?.intValue,
            modDate: attrs[.modificationDate] as? Date
        )
    }

    private func readFromDiskUnlocked(at url: URL) -> [String: String] {
        guard let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode([String: String].self, from: data) else {
            cache = [:]
            cachedFingerprint = diskFingerprint(at: url)
            return [:]
        }
        cache = decoded
        cachedFingerprint = diskFingerprint(at: url)
        return decoded
    }

    private func loadUnlocked() -> [String: String] {
        guard let url = try? fileURL() else {
            return cache ?? [:]
        }
        let fp = diskFingerprint(at: url)
        if let cache, fp == cachedFingerprint {
            return cache
        }
        return readFromDiskUnlocked(at: url)
    }

    private func mutateUnlocked(_ update: (inout [String: String]) -> Bool) {
        guard let url = try? fileURL() else { return }
        func apply() {
            var map = readFromDiskUnlocked(at: url)
            guard update(&map) else { return }
            cache = map
            if let data = try? JSONEncoder().encode(map) {
                try? data.write(to: url, options: Self.writeOptions)
                cachedFingerprint = diskFingerprint(at: url)
            }
        }
        if let lurl = try? lockURL() {
            CrossProcessFileLock.withRMWLock(at: lurl) {
                apply()
            }
        } else {
            apply()
        }
    }

    func string(forKey key: String) -> String? {
        lock.lock(); defer { lock.unlock() }
        let map = loadUnlocked()
        if let value = map[key] { return value }
        if let legacy = UserDefaults.standard.string(forKey: key) {
            mutateUnlocked { latest in
                if latest[key] != nil { return false }
                latest[key] = legacy
                return true
            }
            return legacy
        }
        return nil
    }

    func set(_ value: String, forKey key: String) {
        lock.lock(); defer { lock.unlock() }
        mutateUnlocked { map in
            if map[key] == value { return false }
            map[key] = value
            return true
        }
    }

    func bool(forKey key: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        let map = loadUnlocked()
        if let raw = map[key] { return raw == "1" || raw == "true" }
        if UserDefaults.standard.object(forKey: key) != nil {
            let legacy = UserDefaults.standard.bool(forKey: key)
            let encoded = legacy ? "1" : "0"
            mutateUnlocked { latest in
                if latest[key] != nil { return false }
                latest[key] = encoded
                return true
            }
            return legacy
        }
        return false
    }

    func set(_ value: Bool, forKey key: String) {
        set(value ? "1" : "0", forKey: key)
    }

    func double(forKey key: String) -> Double {
        lock.lock(); defer { lock.unlock() }
        let map = loadUnlocked()
        if let raw = map[key], let v = Double(raw) { return v }
        if UserDefaults.standard.object(forKey: key) != nil {
            let legacy = UserDefaults.standard.double(forKey: key)
            let encoded = String(legacy)
            mutateUnlocked { latest in
                if latest[key] != nil { return false }
                latest[key] = encoded
                return true
            }
            return legacy
        }
        return 0
    }

    func set(_ value: Double, forKey key: String) {
        set(String(value), forKey: key)
    }

    func removeObject(forKey key: String) {
        lock.lock(); defer { lock.unlock() }
        mutateUnlocked { map in
            map.removeValue(forKey: key) != nil
        }
        UserDefaults.standard.removeObject(forKey: key)
    }
}

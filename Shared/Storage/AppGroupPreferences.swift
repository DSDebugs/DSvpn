import Foundation

/// App Group JSON-backed key-value store for user preferences that must survive
/// p12 Bundle ID resigning (where sandbox `UserDefaults.standard` is wiped).
/// Transparently migrates legacy keys from `UserDefaults.standard` on first read.
final class AppGroupPreferences: @unchecked Sendable {
    static let shared = AppGroupPreferences()

    private let lock = NSLock()
    private let filename = "app-preferences.json"
    private let lockFilename = ".app-preferences.lock"
    private static let writeOptions: Data.WritingOptions = [.atomic, .completeFileProtectionUntilFirstUserAuthentication]
    private var cache: [String: String]?

    private func fileURL() throws -> URL {
        try WARPConfiguration.container().appendingPathComponent(filename)
    }

    private func lockURL() throws -> URL {
        try WARPConfiguration.container().appendingPathComponent(lockFilename)
    }

    private func loadUnlocked() -> [String: String] {
        if let cache { return cache }
        guard let url = try? fileURL(),
              let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode([String: String].self, from: data) else {
            cache = [:]
            return [:]
        }
        cache = decoded
        return decoded
    }

    private func saveUnlocked(_ map: [String: String]) {
        cache = map
        guard let url = try? fileURL(),
              let data = try? JSONEncoder().encode(map) else { return }
        if let lurl = try? lockURL() {
            CrossProcessFileLock.withLock(at: lurl) {
                try? data.write(to: url, options: Self.writeOptions)
            }
        } else {
            try? data.write(to: url, options: Self.writeOptions)
        }
    }

    func string(forKey key: String) -> String? {
        lock.lock(); defer { lock.unlock() }
        var map = loadUnlocked()
        if let value = map[key] { return value }
        if let legacy = UserDefaults.standard.string(forKey: key) {
            map[key] = legacy
            saveUnlocked(map)
            return legacy
        }
        return nil
    }

    func set(_ value: String, forKey key: String) {
        lock.lock(); defer { lock.unlock() }
        var map = loadUnlocked()
        if map[key] == value { return }
        map[key] = value
        saveUnlocked(map)
    }

    func bool(forKey key: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        var map = loadUnlocked()
        if let raw = map[key] { return raw == "1" || raw == "true" }
        if UserDefaults.standard.object(forKey: key) != nil {
            let legacy = UserDefaults.standard.bool(forKey: key)
            map[key] = legacy ? "1" : "0"
            saveUnlocked(map)
            return legacy
        }
        return false
    }

    func set(_ value: Bool, forKey key: String) {
        set(value ? "1" : "0", forKey: key)
    }

    func double(forKey key: String) -> Double {
        lock.lock(); defer { lock.unlock() }
        var map = loadUnlocked()
        if let raw = map[key], let v = Double(raw) { return v }
        if UserDefaults.standard.object(forKey: key) != nil {
            let legacy = UserDefaults.standard.double(forKey: key)
            map[key] = String(legacy)
            saveUnlocked(map)
            return legacy
        }
        return 0
    }

    func set(_ value: Double, forKey key: String) {
        set(String(value), forKey: key)
    }

    func removeObject(forKey key: String) {
        lock.lock(); defer { lock.unlock() }
        var map = loadUnlocked()
        if map.removeValue(forKey: key) != nil {
            saveUnlocked(map)
        }
        UserDefaults.standard.removeObject(forKey: key)
    }
}

import Foundation

struct TrafficStats: Codable, Equatable, Sendable {
    var dayKey: String
    var todayBytes: UInt64
    var totalBytes: UInt64

    static func dayKey(for date: Date) -> String {
        let comps = Calendar.current.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", comps.year ?? 0, comps.month ?? 0, comps.day ?? 0)
    }

    static func empty(now: Date = Date()) -> Self {
        Self(dayKey: dayKey(for: now), todayBytes: 0, totalBytes: 0)
    }

    func normalized(now: Date = Date()) -> Self {
        let currentKey = Self.dayKey(for: now)
        if dayKey == currentKey { return self }
        return Self(dayKey: currentKey, todayBytes: 0, totalBytes: totalBytes)
    }

    mutating func add(_ deltaBytes: UInt64, now: Date = Date()) {
        let currentKey = Self.dayKey(for: now)
        if dayKey != currentKey {
            dayKey = currentKey
            todayBytes = 0
        }
        guard deltaBytes > 0 else { return }
        todayBytes &+= deltaBytes
        totalBytes &+= deltaBytes
    }
}

final class TrafficStatsStore: @unchecked Sendable {
    static let shared = TrafficStatsStore()
    private let lock = NSLock()
    private let filename = "traffic-stats.json"

    private func fileURL() throws -> URL {
        try WARPConfiguration.container().appendingPathComponent(filename)
    }

    func load(now: Date = Date()) -> TrafficStats {
        lock.lock()
        defer { lock.unlock() }
        return loadLocked(now: now)
    }

    func save(_ stats: TrafficStats) {
        lock.lock()
        defer { lock.unlock() }
        saveLocked(stats)
    }

    @discardableResult
    func add(deltaBytes: UInt64, now: Date = Date()) -> TrafficStats {
        lock.lock()
        defer { lock.unlock() }
        var stats = loadLocked(now: now)
        if deltaBytes > 0 {
            stats.add(deltaBytes, now: now)
            saveLocked(stats)
        }
        return stats
    }

    private func loadLocked(now: Date) -> TrafficStats {
        guard let url = try? fileURL(),
              FileManager.default.fileExists(atPath: url.path),
              let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode(TrafficStats.self, from: data) else {
            return .empty(now: now)
        }
        return decoded.normalized(now: now)
    }

    private func saveLocked(_ stats: TrafficStats) {
        guard let url = try? fileURL(),
              let data = try? JSONEncoder().encode(stats) else { return }
        try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
}

import Foundation
import os

enum Diagnostics {
    private static let lock = NSLock()
    private static let logger = Logger(subsystem: AppIdentity.diagnosticsSubsystem, category: "WARP")
    private static let dateFormatter = ISO8601DateFormatter()
    private static let maxBytes: UInt64 = 256_000

    static func reset(_ process: String) {
        lock.lock(); defer { lock.unlock() }
        guard let root = try? WARPConfiguration.container() else { return }
        try? FileManager.default.removeItem(at: root.appendingPathComponent("\(process).log"))
        try? FileManager.default.removeItem(at: root.appendingPathComponent("\(process).log.1"))
    }

    static func record(_ message: String, process: String) {
        // Never log configuration or key material.
        logger.notice("\(process, privacy: .public): \(message, privacy: .public)")
        lock.lock(); defer { lock.unlock() }
        guard let root = try? WARPConfiguration.container() else { return }
        let url = root.appendingPathComponent("\(process).log")
        let archive = root.appendingPathComponent("\(process).log.1")
        let line = "\(dateFormatter.string(from: Date())) \(message)\n"
        guard let data = line.data(using: .utf8) else { return }
        let fm = FileManager.default
        if fm.fileExists(atPath: url.path) {
            let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize).map(UInt64.init) ?? 0
            if size >= maxBytes {
                try? fm.removeItem(at: archive)
                try? fm.moveItem(at: url, to: archive)
                try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                return
            }
            if let file = try? FileHandle(forWritingTo: url) {
                defer { try? file.close() }
                _ = try? file.seekToEnd()
                try? file.write(contentsOf: data)
                return
            }
        }
        try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    static func read(_ process: String) -> String {
        lock.lock(); defer { lock.unlock() }
        guard let root = try? WARPConfiguration.container() else { return "" }
        let archive = (try? String(contentsOf: root.appendingPathComponent("\(process).log.1"), encoding: .utf8)) ?? ""
        let current = (try? String(contentsOf: root.appendingPathComponent("\(process).log"), encoding: .utf8)) ?? ""
        return archive + current
    }
}

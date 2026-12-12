import Foundation
import os

enum Diagnostics {
    private static let ioQueue = DispatchQueue(label: "\(AppIdentity.effectiveBundleID).diagnostics.io", qos: .utility)
    private static let logger = Logger(subsystem: AppIdentity.diagnosticsSubsystem, category: "WARP")
    private static let dateFormatter = ISO8601DateFormatter()
    private static let maxBytes: UInt64 = 128 * 1024

    private static func tryWithFileLock<T>(root: URL, process: String, _ body: () -> T) -> T? {
        CrossProcessFileLock.tryWithLock(at: root.appendingPathComponent(".\(process).log.lock"), body)
    }

    static let defaultProcesses = ["app", "probe", "tunnel"]

    static func reset(_ process: String) {
        ioQueue.sync {
            guard let root = try? WARPConfiguration.container() else { return }
            _ = tryWithFileLock(root: root, process: process) {
                try? FileManager.default.removeItem(at: root.appendingPathComponent("\(process).log"))
                try? FileManager.default.removeItem(at: root.appendingPathComponent("\(process).log.1"))
            }
        }
    }

    static func resetAll(_ processes: [String] = defaultProcesses) {
        ioQueue.sync {
            guard let root = try? WARPConfiguration.container() else { return }
            let fm = FileManager.default
            for process in processes {
                _ = tryWithFileLock(root: root, process: process) {
                    try? fm.removeItem(at: root.appendingPathComponent("\(process).log"))
                    try? fm.removeItem(at: root.appendingPathComponent("\(process).log.1"))
                }
            }
            _ = tryWithFileLock(root: root, process: "snapshot") {
                try? fm.removeItem(at: root.appendingPathComponent("last-tunnel-snapshot.txt"))
            }
        }
    }

    static func hasLogs(_ processes: [String] = defaultProcesses) -> Bool {
        ioQueue.sync {
            guard let root = try? WARPConfiguration.container() else { return false }
            let fm = FileManager.default
            for process in processes {
                for suffix in ["\(process).log", "\(process).log.1"] {
                    let url = root.appendingPathComponent(suffix)
                    if fm.fileExists(atPath: url.path),
                       let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize),
                       size > 0 {
                        return true
                    }
                }
            }
            return false
        }
    }

    static func rotatePreservingTail(_ process: String, maxLines: Int = 200) {
        ioQueue.sync {
            guard let root = try? WARPConfiguration.container() else { return }
            _ = tryWithFileLock(root: root, process: process) {
                let url = root.appendingPathComponent("\(process).log")
                let archive = root.appendingPathComponent("\(process).log.1")
                let previous = (try? String(contentsOf: url, encoding: .utf8)) ?? ""
                try? FileManager.default.removeItem(at: archive)
                let lines = previous.split(separator: "\n", omittingEmptySubsequences: true)
                if lines.isEmpty {
                    try? FileManager.default.removeItem(at: url)
                    return
                }
                let tail = lines.suffix(maxLines).joined(separator: "\n")
                let ts = dateFormatter.string(from: Date())
                let header = "\(ts) --- previous \(process) tail (\(min(lines.count, maxLines)) lines) ---\n\(tail)\n\(ts) --- new \(process) session ---\n"
                if let data = header.data(using: .utf8) {
                    try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                }
            }
        }
    }

    static func saveLastTunnelSnapshot(_ text: String) {
        ioQueue.async {
            guard let root = try? WARPConfiguration.container() else { return }
            _ = tryWithFileLock(root: root, process: "snapshot") {
                let url = root.appendingPathComponent("last-tunnel-snapshot.txt")
                let payload = "\(dateFormatter.string(from: Date())) \(text)"
                if let data = payload.data(using: .utf8) {
                    try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                }
            }
        }
    }

    static func loadLastTunnelSnapshot() -> String? {
        ioQueue.sync {
            guard let root = try? WARPConfiguration.container() else { return nil }
            let raw = tryWithFileLock(root: root, process: "snapshot") { () -> String in
                let url = root.appendingPathComponent("last-tunnel-snapshot.txt")
                return (try? String(contentsOf: url, encoding: .utf8)) ?? ""
            }
            let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return trimmed.isEmpty ? nil : trimmed
        }
    }

    static func record(_ message: String, process: String) {
        // Never log configuration or key material.
        logger.notice("\(process, privacy: .public): \(message, privacy: .public)")
        let timestamp = Date()
        ioQueue.async {
            guard let root = try? WARPConfiguration.container() else { return }
            _ = tryWithFileLock(root: root, process: process) {
                let url = root.appendingPathComponent("\(process).log")
                let archive = root.appendingPathComponent("\(process).log.1")
                let line = "\(dateFormatter.string(from: timestamp)) \(message)\n"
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
        }
    }

    static func read(_ process: String) -> String {
        ioQueue.sync {
            readUnlocked(process)
        }
    }

    static func readMerged(_ processes: [String]) -> String {
        ioQueue.sync {
            var entries: [(timestamp: String, order: Int, text: String)] = []
            var order = 0
            for process in processes {
                let content = readUnlocked(process)
                guard !content.isEmpty else { continue }
                var currentTS = ""
                var currentLines: [String] = []
                for rawLine in content.split(separator: "\n", omittingEmptySubsequences: true) {
                    let line = String(rawLine)
                    if let ts = isoTimestampPrefix(line) {
                        if !currentLines.isEmpty {
                            entries.append((currentTS, order, currentLines.joined(separator: "\n")))
                            order += 1
                            currentLines.removeAll(keepingCapacity: true)
                        }
                        currentTS = ts
                        currentLines.append(line)
                    } else {
                        currentLines.append(line)
                    }
                }
                if !currentLines.isEmpty {
                    entries.append((currentTS, order, currentLines.joined(separator: "\n")))
                    order += 1
                }
            }
            entries.sort {
                if $0.timestamp != $1.timestamp {
                    if $0.timestamp.isEmpty { return false }
                    if $1.timestamp.isEmpty { return true }
                    return $0.timestamp < $1.timestamp
                }
                return $0.order < $1.order
            }
            return entries.map(\.text).joined(separator: "\n")
        }
    }

    private static func readUnlocked(_ process: String) -> String {
        guard let root = try? WARPConfiguration.container() else { return "" }
        let archive = (try? String(contentsOf: root.appendingPathComponent("\(process).log.1"), encoding: .utf8)) ?? ""
        let current = (try? String(contentsOf: root.appendingPathComponent("\(process).log"), encoding: .utf8)) ?? ""
        let combined = archive + current
        if combined.utf8.count > Int(maxBytes) {
            let tail = String(combined.suffix(Int(maxBytes)))
            if let nl = tail.firstIndex(of: "\n") {
                return String(tail[tail.index(after: nl)...])
            }
            return tail
        }
        return combined
    }

    private static func isoTimestampPrefix(_ line: String) -> String? {
        guard line.count >= 20 else { return nil }
        let idx4 = line.index(line.startIndex, offsetBy: 4)
        let idx7 = line.index(line.startIndex, offsetBy: 7)
        let idx10 = line.index(line.startIndex, offsetBy: 10)
        let idx13 = line.index(line.startIndex, offsetBy: 13)
        let idx16 = line.index(line.startIndex, offsetBy: 16)
        let idx19 = line.index(line.startIndex, offsetBy: 19)
        let idx20 = line.index(line.startIndex, offsetBy: 20)
        guard line[idx4] == "-", line[idx7] == "-", line[idx10] == "T",
              line[idx13] == ":", line[idx16] == ":", line[idx19] == "Z" else { return nil }
        return String(line[..<idx20])
    }
}

import Darwin
import Foundation
import os

/// Lightweight non-blocking POSIX `flock` wrapper for coordinating App Group file mutations
/// between the main app and the PacketTunnel extension without risking iOS `0xdead10cc`
/// background lock termination or indefinite packet-pipeline stalls.
enum CrossProcessFileLock {
    private static let logger = Logger(subsystem: AppIdentity.diagnosticsSubsystem, category: "FileLock")
    /// Acquires an exclusive advisory lock using `LOCK_EX | LOCK_NB` with bounded short backoff.
    /// Returns `nil` if the lock cannot be acquired within `timeoutMs`.
    @discardableResult
    static func tryWithLock<T>(at lockURL: URL, timeoutMs: Int = 40, _ body: () throws -> T) rethrows -> T? {
        let fd = Darwin.open(lockURL.path, O_CREAT | O_RDWR, mode_t(0o600))
        guard fd >= 0 else {
            return try body()
        }
        defer {
            Darwin.close(fd)
        }
        var acquired = false
        let maxAttempts = max(1, timeoutMs / 2)
        for attempt in 0..<maxAttempts {
            if flock(fd, LOCK_EX | LOCK_NB) == 0 {
                acquired = true
                break
            }
            let err = errno
            if err != EWOULDBLOCK && err != EAGAIN && err != EINTR {
                break
            }
            if attempt + 1 < maxAttempts {
                usleep(2_000)
            }
        }
        guard acquired else { return nil }
        defer { flock(fd, LOCK_UN) }
        return try body()
    }

    /// Best-effort bounded lock: waits up to `timeoutMs` via non-blocking retries, then proceeds
    /// so critical atomic-rename writes never deadlock or trigger `0xdead10cc`.
    static func withLock<T>(at lockURL: URL, timeoutMs: Int = 40, _ body: () throws -> T) rethrows -> T {
        if let result = try tryWithLock(at: lockURL, timeoutMs: timeoutMs, body) {
            return result
        }
        logger.warning("CrossProcessFileLock timed out after \(timeoutMs)ms for \(lockURL.lastPathComponent, privacy: .public); proceeding with atomic fallback")
        return try body()
    }

    /// Extended bounded lock for read-modify-write sequences (e.g. traffic stats, preferences, account lists)
    /// to reduce lost updates across main app and PacketTunnel extension without blocking indefinitely.
    static func withRMWLock<T>(at lockURL: URL, timeoutMs: Int = 120, _ body: () throws -> T) rethrows -> T {
        if let result = try tryWithLock(at: lockURL, timeoutMs: timeoutMs, body) {
            return result
        }
        logger.warning("CrossProcessFileLock RMW timed out after \(timeoutMs)ms for \(lockURL.lastPathComponent, privacy: .public); proceeding with atomic fallback")
        return try body()
    }
}

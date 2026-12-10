import Darwin
import Foundation

/// Lightweight POSIX `flock` wrapper for coordinating App Group file mutations
/// between the main app and the PacketTunnel extension across processes.
enum CrossProcessFileLock {
    static func withLock<T>(at lockURL: URL, _ body: () throws -> T) rethrows -> T {
        let fd = Darwin.open(lockURL.path, O_CREAT | O_RDWR, mode_t(0o600))
        guard fd >= 0 else {
            return try body()
        }
        defer {
            flock(fd, LOCK_UN)
            Darwin.close(fd)
        }
        // Retry on EINTR to guarantee mutual exclusion across signals.
        while flock(fd, LOCK_EX) != 0 {
            if errno != EINTR { break }
        }
        return try body()
    }
}

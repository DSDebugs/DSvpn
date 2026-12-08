import Foundation
import Network

/// Lightweight foreground health & path-change watchdog that triggers seamless hot-switch failover.
@MainActor
final class TunnelWatchdog {
    private var monitor: NWPathMonitor?
    private let monitorQueue = DispatchQueue(label: "com.DSVPN.app.watchdog")
    private var healthTask: Task<Void, Never>?
    private var lastInterfaceKey: String?
    private var startedAt: TimeInterval = 0
    private var consecutiveFailures = 0
    private var running = false

    func start(
        checkInterval: TimeInterval = 60,
        probe: @escaping @MainActor () async -> Bool,
        onFailoverNeeded: @escaping @MainActor () async -> Void
    ) {
        guard !running else { return }
        running = true
        consecutiveFailures = 0
        startedAt = ProcessInfo.processInfo.systemUptime

        let pathMonitor = NWPathMonitor()
        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard path.status == .satisfied else { return }
            let uniqueNames = Set(
                path.availableInterfaces
                    .filter { $0.type == .wifi || $0.type == .cellular || $0.type == .wiredEthernet }
                    .map(\.name)
            )
            let key = uniqueNames.sorted().joined(separator: ",")
            Task { @MainActor [weak self] in
                guard let self, self.running else { return }
                let warmedUp = (ProcessInfo.processInfo.systemUptime - self.startedAt) >= 5
                if warmedUp, let previous = self.lastInterfaceKey, previous != key, !key.isEmpty {
                    Diagnostics.record("watchdog detected network transition \(previous) -> \(key)", process: "app")
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                    guard self.running else { return }
                    let ok = await probe()
                    if !ok {
                        await onFailoverNeeded()
                    }
                }
                if !key.isEmpty {
                    self.lastInterfaceKey = key
                }
            }
        }
        pathMonitor.start(queue: monitorQueue)
        monitor = pathMonitor

        healthTask = Task { [weak self] in
            let intervalNS = UInt64(max(15, checkInterval) * 1_000_000_000)
            while !Task.isCancelled {
                do { try await Task.sleep(nanoseconds: intervalNS) } catch { break }
                guard let self, self.running else { break }
                let ok = await probe()
                if ok {
                    self.consecutiveFailures = 0
                } else {
                    self.consecutiveFailures += 1
                    Diagnostics.record("watchdog probe failed (\(self.consecutiveFailures)/3)", process: "app")
                    if self.consecutiveFailures >= 3 {
                        self.consecutiveFailures = 0
                        await onFailoverNeeded()
                    }
                }
            }
        }
    }

    func stop() {
        running = false
        consecutiveFailures = 0
        lastInterfaceKey = nil
        healthTask?.cancel()
        healthTask = nil
        monitor?.cancel()
        monitor = nil
    }
}

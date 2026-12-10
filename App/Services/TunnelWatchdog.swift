import Foundation

/// Lightweight foreground health & path-change watchdog that triggers seamless hot-switch failover.
@MainActor
final class TunnelWatchdog {
    private var healthTask: Task<Void, Never>?
    private var transitionTask: Task<Void, Never>?
    private var probeHandler: (@MainActor () async -> Bool)?
    private var failoverHandler: (@MainActor () async -> Void)?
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
        probeHandler = probe
        failoverHandler = onFailoverNeeded

        healthTask = Task { [weak self] in
            let intervalNS = UInt64(max(15, checkInterval) * 1_000_000_000)
            while !Task.isCancelled {
                do { try await Task.sleep(nanoseconds: intervalNS) } catch { break }
                guard let self, self.running, let probe = self.probeHandler, let failover = self.failoverHandler else { break }
                let ok = await probe()
                guard self.running, !Task.isCancelled else { break }
                if ok {
                    self.consecutiveFailures = 0
                } else {
                    self.consecutiveFailures += 1
                    Diagnostics.record("watchdog probe failed (\(self.consecutiveFailures)/3)", process: "app")
                    if self.consecutiveFailures >= 3 {
                        self.consecutiveFailures = 0
                        await failover()
                    }
                }
            }
        }
    }

    /// Consumes path updates from `VPNModel`'s single `NWPathMonitor`, cancelling any superseded transition task.
    func handlePathUpdate(interfaceKey key: String) {
        guard running, !key.isEmpty else { return }
        let warmedUp = (ProcessInfo.processInfo.systemUptime - startedAt) >= 5
        let previous = lastInterfaceKey
        lastInterfaceKey = key

        guard warmedUp, let previous, previous != key else { return }
        Diagnostics.record("watchdog detected network transition \(previous) -> \(key)", process: "app")

        transitionTask?.cancel()
        transitionTask = Task { [weak self] in
            do { try await Task.sleep(nanoseconds: 2_000_000_000) } catch { return }
            guard let self, self.running, !Task.isCancelled,
                  let probe = self.probeHandler, let failover = self.failoverHandler else { return }
            let ok = await probe()
            guard self.running, !Task.isCancelled else { return }
            if !ok {
                await failover()
            }
        }
    }

    func stop() {
        running = false
        consecutiveFailures = 0
        lastInterfaceKey = nil
        probeHandler = nil
        failoverHandler = nil
        transitionTask?.cancel()
        transitionTask = nil
        healthTask?.cancel()
        healthTask = nil
    }
}

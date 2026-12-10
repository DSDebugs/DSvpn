import BackgroundTasks
import Foundation
import os

/// Manages native iOS `BGAppRefreshTask` scheduling so split rules stay fresh in the background
/// without requiring any special Apple entitlement (100% compatible with personal P12 / LCsign).
@MainActor
final class BackgroundRefreshManager {
    static let shared = BackgroundRefreshManager()

    private var registered = false

    private init() {}

    /// Reads the permitted refresh task identifier dynamically from `Info.plist` so it never
    /// mismatches if an external signer (e.g. LCsign) rewrites the app's Bundle ID.
    static func resolvedTaskIdentifier(from bundle: Bundle = .main) -> String {
        if let list = bundle.object(forInfoDictionaryKey: "BGTaskSchedulerPermittedIdentifiers") as? [String],
           let first = list.first?.trimmingCharacters(in: .whitespacesAndNewlines),
           !first.isEmpty {
            return first
        }
        return AppIdentity.effectiveBundleID + ".refresh"
    }

    /// Registers the background app refresh handler once during app launch (`App.init()`).
    func register(model: VPNModel) {
        guard !registered else { return }
        registered = true
        let identifier = Self.resolvedTaskIdentifier()
        BGTaskScheduler.shared.register(forTaskWithIdentifier: identifier, using: nil) { task in
            guard let refreshTask = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            Task { @MainActor in
                self.handleAppRefresh(refreshTask, model: model)
            }
        }
    }

    /// Schedules the next background app refresh window (default: earliest after 4 hours).
    func scheduleNextRefresh(earliestAfter interval: TimeInterval = 4 * 3600) {
        let request = BGAppRefreshTaskRequest(identifier: Self.resolvedTaskIdentifier())
        request.earliestBeginDate = Date(timeIntervalSinceNow: max(15 * 60, interval))
        do {
            try BGTaskScheduler.shared.submit(request)
        } catch {
            Diagnostics.record("bg refresh schedule skipped: \(error.localizedDescription)", process: "app")
        }
    }

    private func handleAppRefresh(_ task: BGAppRefreshTask, model: VPNModel) {
        // Always chain the next refresh window immediately so periodic refreshes stay alive.
        scheduleNextRefresh()

        let finished = OSAllocatedUnfairLock<Bool>(initialState: false)
        let completeOnce: @Sendable (Bool) -> Void = { success in
            let shouldComplete = finished.withLock { done -> Bool in
                if done { return false }
                done = true
                return true
            }
            if shouldComplete {
                task.setTaskCompleted(success: success)
            }
        }

        let workTask = Task { @MainActor in
            _ = await model.refreshAllSplitRules(onlyDue: true)
            Diagnostics.record("bg refresh completed split rules check", process: "app")
            completeOnce(true)
        }

        // Enforce a 20s soft budget so iOS never kills the process for exceeding ~30s background limit.
        let timeoutTask = Task {
            try? await Task.sleep(for: .seconds(20))
            if !Task.isCancelled {
                workTask.cancel()
                completeOnce(false)
            }
        }

        task.expirationHandler = {
            workTask.cancel()
            timeoutTask.cancel()
            completeOnce(false)
        }

        Task {
            await workTask.value
            timeoutTask.cancel()
        }
    }
}

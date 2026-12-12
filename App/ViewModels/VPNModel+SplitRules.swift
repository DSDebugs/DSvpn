import Foundation
import Network
import NetworkExtension
import Observation
import SwiftUI
import UIKit

extension VPNModel {
    func scheduleRoutingSync() {
        routingSyncPending = true
        routingSyncDebounceTask?.cancel()
        routingSyncDebounceTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(350))
            guard !Task.isCancelled, let self else { return }
            self.routingSyncDebounceTask = nil
            self.resumeRoutingSync()
        }
    }

    func resumeRoutingSync() {
        guard routingSyncPending, routingSyncTask == nil, connected, !switching, !measuring, !hotSwitchInFlight else { return }
        routingSyncPending = false
        routingSyncTask = Task { [self] in
            defer { routingSyncTask = nil; resumeRoutingSync() }
            do { try await applyRouting() }
            catch {
                Diagnostics.record("route reload failed: \(error.localizedDescription)", process: "app")
            }
        }
    }

    func applyRouting() async throws {
        guard connected, !switching, !measuring, let current = runtimeState else { return }
        let desired = settings.routing
        let desiredRevision: String?
        if desired.mode == .split {
            guard let revision = try? SplitRuleStore.shared.currentRevision() else {
                throw WARPError.message("分流索引尚未发布或损坏，拒绝切换路由。")
            }
            desiredRevision = revision
        } else { desiredRevision = nil }
        guard desired != current.settings.routing || desiredRevision != current.routingRevision else { return }
        switching = true
        defer { switching = false; refreshStatus() }
        let state = try await hotSwitch(to: current.endpoint, automatic: current.automatic,
            routing: .init(preferences: desired, revision: desiredRevision))
        acceptRuntime(state, preservingVerification: true)
        let desiredLockdown = settings.privacyMode == .strict
            && (desired.mode == .global || splitRuleConfig.finalAction != .direct)
        if desiredLockdown != runningIncludeAllNetworks {
            message = "路由策略已切换；强力锁网级别变更将在重新连接后完全生效"
        }
    }

    // MARK: - Split Rule Subscriptions & FINAL Policy

    func fetchSplitRuleLogs() async -> SplitRuleLogSnapshot? {
        Task.detached(priority: .utility) { SplitRuleLogStore.shared.touchViewerHeartbeat() }
        if !splitLogsIPCUnavailable,
           let session = manager?.connection as? NETunnelProviderSession, session.status == .connected {
            if let data = try? await ProviderMessageClient.send(Data("split_logs".utf8), timeout: 0.6, using: {
                try session.sendProviderMessage($0, responseHandler: $1)
            }),
               let decoded = try? JSONDecoder().decode(SplitRuleLogSnapshot.self, from: data) {
                return decoded
            }
            splitLogsIPCUnavailable = true
        }
        return await Task.detached(priority: .userInitiated) {
            SplitRuleLogStore.shared.loadSnapshot()
        }.value
    }

    func clearSplitRuleLogs() async {
        SplitRuleLogStore.shared.markCleared()
        guard let session = manager?.connection as? NETunnelProviderSession, session.status == .connected else { return }
        _ = try? await ProviderMessageClient.send(Data("split_logs_clear".utf8), timeout: 1.5) {
            try session.sendProviderMessage($0, responseHandler: $1)
        }
    }

    func reloadSplitRules() {
        guard splitPublishTask == nil else { return }
        splitRuleConfig = SplitRuleStore.shared.loadConfig()
        publishedSplitRevision = try? SplitRuleStore.shared.currentRevision()
        if publishedSplitRevision == nil || AppGroupPreferences.shared.bool(forKey: Self.pendingSplitKey) {
            _ = persistAndApplySplitRules()
        }
    }

    func setFinalSplitAction(_ action: RuleAction) {
        guard splitRuleConfig.finalAction != action else { return }
        splitRuleConfig.finalAction = action
        persistAndApplySplitRules()
    }

    func toggleSplitRule(id: UUID, enabled: Bool) {
        guard let idx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == id }) else { return }
        splitRuleConfig.subscriptions[idx].enabled = enabled
        persistAndApplySplitRules()
    }

    func moveSplitRule(id: UUID, offset: Int) {
        guard let idx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == id }) else { return }
        let target = idx + offset
        guard splitRuleConfig.subscriptions.indices.contains(target) else { return }
        let item = splitRuleConfig.subscriptions.remove(at: idx)
        splitRuleConfig.subscriptions.insert(item, at: target)
        persistAndApplySplitRules()
    }

    func deleteSplitRule(id: UUID) {
        guard let idx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == id }),
              !splitRuleConfig.subscriptions[idx].isBuiltIn else { return }
        splitRuleConfig.subscriptions.remove(at: idx)
        SplitRuleStore.shared.removeParsed(id: id)
        persistAndApplySplitRules()
    }

    @discardableResult
    func saveSplitRule(_ subscription: RuleSubscription, fetchNow: Bool) async -> String? {
        var sub = subscription
        if fetchNow {
            do {
                let parsed = try await SplitRuleFetcher.fetchAndParse(urlString: sub.url)
                try SplitRuleStore.shared.saveParsedChecked(parsed, id: sub.id)
                sub.ipCount = parsed.ipv4CIDRs.count
                sub.domainCount = parsed.domainCount
                sub.lastUpdatedAt = Date()
                sub.lastError = nil
            } catch {
                Diagnostics.record("split rule fetch failed name=\(sub.name) err=\(error.localizedDescription)", process: "app")
                return error.localizedDescription
            }
        }
        upsertSplitSubscription(sub)
        return await persistAndApplySplitRules().value
    }

    func refreshAllSplitRules(onlyDue: Bool) async -> String {
        if let activeTask = splitRefreshTask {
            return await activeTask.value
        }
        let targets = splitRuleConfig.subscriptions.filter { sub in
            guard !sub.isCustom else { return false }
            return onlyDue ? sub.isDueForUpdate : sub.enabled
        }
        guard !targets.isEmpty else { return "所有规则均在有效期内" }
        let task = Task<String, Never> { @MainActor [self] in
            updatingSplitRules = true
            defer { updatingSplitRules = false; splitRefreshTask = nil }
        var succeeded = 0
        var failed = 0
        for sub in targets {
            var updated = sub
            do {
                let parsed = try await SplitRuleFetcher.fetchAndParse(urlString: sub.url)
                try SplitRuleStore.shared.saveParsedChecked(parsed, id: sub.id)
                updated.ipCount = parsed.ipv4CIDRs.count
                updated.domainCount = parsed.domainCount
                updated.lastUpdatedAt = Date()
                updated.lastError = nil
                succeeded += 1
            } catch {
                updated.lastError = error.localizedDescription
                Diagnostics.record("split rule sync failed name=\(sub.name) err=\(error.localizedDescription)", process: "app")
                failed += 1
            }
            upsertSplitSubscription(updated)
        }
        if let issue = await persistAndApplySplitRules().value { return issue }
            if failed == 0 {
                return "已更新 \(succeeded) 组规则"
            }
            return "已更新 \(succeeded) 组，\(failed) 组失败"
        }
        splitRefreshTask = task
        return await task.value
    }

    @discardableResult
    func saveCustomSplitRuleGroup(_ group: RuleSubscription) async -> String? {
        var sub = group
        sub.isCustom = true
        sub.url = ""
        sub.updateInterval = .manual
        sub.isBuiltIn = false
        sub.action = sub.customEntries.first?.action ?? sub.action
        sub.ipCount = sub.customEntries.filter { $0.matchType == .ip }.count
        sub.domainCount = sub.customEntries.filter { $0.matchType != .ip }.count
        sub.lastUpdatedAt = Date()
        sub.lastError = nil
        upsertSplitSubscription(sub)
        return await persistAndApplySplitRules().value
    }

    /// Quick-adds or overrides a single rule from SplitRuleLogView into the unified `日志自定义规则` group.
    func addRuleFromSplitLog(
        pattern: String,
        matchType: CustomRuleMatchType,
        action: RuleAction,
        originalAction: RuleAction? = nil,
        originalDetail: String? = nil
    ) async -> (ok: Bool, message: String) {
        let normalized: String
        do {
            normalized = try CustomSplitRuleHelper.normalizePattern(pattern, matchType: matchType)
        } catch {
            return (false, error.localizedDescription)
        }
        let newEntry = CustomSplitRuleEntry(pattern: normalized, matchType: matchType, action: action)
        if let idx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == RuleSubscription.logCustomGroupID }) {
            var group = splitRuleConfig.subscriptions[idx]
            group.isCustom = true
            group.enabled = true
            if let existingIdx = group.customEntries.firstIndex(where: { $0.pattern == normalized && $0.matchType == matchType }) {
                group.customEntries[existingIdx].action = action
            } else {
                group.customEntries.insert(newEntry, at: 0)
            }
            group.action = group.customEntries.first?.action ?? action
            group.ipCount = group.customEntries.filter { $0.matchType == .ip }.count
            group.domainCount = group.customEntries.filter { $0.matchType != .ip }.count
            group.lastUpdatedAt = Date()
            group.lastError = nil
            splitRuleConfig.subscriptions[idx] = group
        } else {
            let group = RuleSubscription(
                id: RuleSubscription.logCustomGroupID,
                name: "日志自定义规则",
                url: "",
                action: action,
                enabled: true,
                updateInterval: .manual,
                customIntervalHours: 24,
                isBuiltIn: false,
                lastUpdatedAt: Date(),
                ipCount: matchType == .ip ? 1 : 0,
                domainCount: matchType == .ip ? 0 : 1,
                lastError: nil,
                isCustom: true,
                customEntries: [newEntry]
            )
            // Place log custom rules right after AdBlock (above AI / Apple / Overseas Proxy) so user overrides work.
            if let adIdx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == RuleSubscription.presetAdBlockID }) {
                splitRuleConfig.subscriptions.insert(group, at: adIdx + 1)
            } else {
                splitRuleConfig.subscriptions.insert(group, at: 0)
            }
        }
        if let issue = await persistAndApplySplitRules().value {
            return (false, issue)
        }
        let mayShadow = (originalDetail != nil && originalDetail != "FINAL" && originalAction != nil && originalAction != action)
            && (splitRuleConfig.subscriptions.firstIndex(where: { $0.id == RuleSubscription.logCustomGroupID }) ?? 0) > 0
        if connected && settings.routing.mode == .split {
            if mayShadow {
                return (true, "已将 \(normalized) 设为\(action.label)（若被上方规则先命中，可上移优先级）")
            }
            return (true, "已将 \(normalized) 设为\(action.label)并生效")
        }
        if settings.routing.mode == .global {
            return (true, "已保存 \(normalized)（切至分流模式后生效）")
        }
        return (true, "已将 \(normalized) 加入「日志自定义规则」")
    }

    func upsertSplitSubscription(_ sub: RuleSubscription) {
        if let idx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == sub.id }) {
            splitRuleConfig.subscriptions[idx] = sub
        } else {
            splitRuleConfig.subscriptions.append(sub)
        }
    }

    @discardableResult
    func persistAndApplySplitRules() -> Task<String?, Never> {
        let snapshot = splitRuleConfig
        splitPublishTask?.cancel()
        let previous = splitPublishTask
        let id = UUID()
        splitPublishID = id
        compilingSplitRules = true
        splitRuleIssue = nil
        AppGroupPreferences.shared.set(true, forKey: Self.pendingSplitKey)
        let task = Task<String?, Never> { [self] in
            _ = await previous?.value
            guard id == splitPublishID else { return "已由较新的规则更新替代" }
            guard !Task.isCancelled else { return "规则发布已取消" }
            defer { if id == splitPublishID { compilingSplitRules = false; splitPublishTask = nil } }
            do {
                let revision = try await Task.detached(priority: .utility) {
                    let store = SplitRuleStore.shared
                    try store.saveConfigChecked(snapshot)
                    return try store.compileAndPublish(config: snapshot).revision
                }.value
                if id == splitPublishID {
                    publishedSplitRevision = revision
                    AppGroupPreferences.shared.removeObject(forKey: Self.pendingSplitKey)
                    if connected && settings.routing.mode == .split { scheduleRoutingSync() }
                }
                return nil
            } catch {
                let reason = "规则未发布：\(error.localizedDescription)"
                if id == splitPublishID { splitRuleIssue = reason }
                Diagnostics.record(reason, process: "app")
                return reason
            }
        }
        splitPublishTask = task
        return task
    }
}

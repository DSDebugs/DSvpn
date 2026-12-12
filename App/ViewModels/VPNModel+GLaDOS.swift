import Foundation
import UserNotifications
import Network

@MainActor
extension VPNModel {
    func reloadGLaDOSState() {
        let snap = gladosStore.snapshot
        gladosSubscriptions = snap.subscriptions
        gladosActiveSubscriptionID = snap.activeSubscriptionID ?? snap.subscriptions.first?.id
        gladosManualNodes = snap.manualNodes
        gladosSlotAssignments = snap.slotAssignments
        gladosSelectionMode = snap.selectionMode
        gladosRuleBindings = snap.ruleBindings
        let subSections = gladosStore.resolvedSubscriptionSections().map { sec in
            GLaDOSSubscriptionGroupSection(
                scopeID: sec.scopeID,
                title: sec.title,
                isManual: sec.isManual,
                groups: sec.groups.map { GLaDOSGroupSection(group: $0.group, nodes: $0.nodes) }
            )
        }
        gladosSubscriptionSections = subSections
        gladosGroups = subSections.flatMap(\.groups)
        syncSelectedGLaDOSNodeFromMode()
        syncRuleOutboundSlots()
    }

    var activeGLaDOSSubscription: GLaDOSSubscriptionBundle? {
        if let id = gladosActiveSubscriptionID,
           let match = gladosSubscriptions.first(where: { $0.id == id }) {
            return match
        }
        return gladosSubscriptions.first
    }

    var allGLaDOSNodes: [AnyTLSNode] {
        (activeGLaDOSSubscription?.nodes ?? []) + gladosManualNodes
    }

    var activeGLaDOSNode: AnyTLSNode? {
        switch gladosSelectionMode {
        case .groupAutoFastest(let groupID):
            if let best = fastestNode(inGroupID: groupID)?.node {
                return best
            }
        case .pinnedNode(let nodeID):
            if let found = allGLaDOSNodes.first(where: { $0.id == nodeID }) {
                return found
            }
        case nil:
            break
        }
        if let id = settings.selectedGLaDOSNodeID,
           let found = allGLaDOSNodes.first(where: { $0.id == id }) {
            return found
        }
        return allGLaDOSNodes.first
    }

    var activeGLaDOSSubscriptionRemark: String {
        if let bundle = activeGLaDOSSubscription {
            let trimmed = bundle.name.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? "AnyTLS 订阅" : trimmed
        }
        if !gladosManualNodes.isEmpty {
            return "自建节点"
        }
        return "AnyTLS"
    }

    func setActiveGLaDOSSubscription(id: String) {
        gladosError = nil
        do {
            try gladosStore.setActiveSubscription(id: id)
            reloadGLaDOSState()
            if connected && isRunningGLaDOS, let target = activeGLaDOSNode {
                beginGLaDOSSwitch(to: target, previousSettings: settings)
            }
        } catch {
            gladosError = error.localizedDescription
        }
    }

    var anytlsSubscriptionSummary: String {
        let total = allGLaDOSNodes.count
        guard total > 0 else { return "未导入订阅" }
        return "\(activeGLaDOSSubscriptionRemark) · \(total) 节点"
    }

    var anytlsGroupSummary: String {
        guard !allGLaDOSNodes.isEmpty else { return "暂未导入节点" }
        if case .groupAutoFastest(let gid) = gladosSelectionMode,
           let grp = gladosGroups.first(where: { $0.group.id == gid })?.group {
            if let best = fastestNode(inGroupID: gid), let ms = best.latencyMs, ms > 0 {
                return "\(grp.name) · \(ms) ms"
            }
            return grp.name
        }
        if let active = activeGLaDOSNode {
            if let ms = gladosLatenciesMs[active.id], ms > 0 {
                return "\(active.localizedDisplayName) · \(ms) ms"
            }
            return active.localizedDisplayName
        }
        return "\(gladosGroups.count) 分组"
    }

    func groupName(for node: AnyTLSNode) -> String {
        if let section = gladosGroups.first(where: { $0.nodes.contains(where: { $0.id == node.id }) }) {
            return section.group.name
        }
        if let code = node.effectiveRegionCode {
            return AnyTLSNode.regionDisplayName(for: code)
        }
        return "待定分组"
    }

    func effectiveSplitRuleNames(for node: AnyTLSNode) -> [String] {
        let direct = boundRuleNames(for: .node(id: node.id))
        if !direct.isEmpty { return direct }
        if let section = gladosGroups.first(where: { $0.nodes.contains(where: { $0.id == node.id }) }) {
            return boundRuleNames(for: .group(id: section.group.id))
        }
        return []
    }

    var gladosSummaryLabel: String {
        let total = allGLaDOSNodes.count
        guard total > 0 else { return "未导入" }
        switch gladosSelectionMode {
        case .groupAutoFastest(let groupID):
            let gName = gladosGroups.first(where: { $0.group.id == groupID })?.group.name ?? "分组"
            return "\(total) 节点 · \(gName)自动最快"
        case .pinnedNode(let nodeID):
            if let node = allGLaDOSNodes.first(where: { $0.id == nodeID }) {
                return "\(total) 节点 · \(node.localizedDisplayName)"
            }
        case nil:
            break
        }
        return "\(total) 节点 · \(gladosGroups.count) 分组"
    }

    func fastestNode(inGroupID groupID: String) -> (node: AnyTLSNode, latencyMs: Int?)? {
        guard let section = gladosGroups.first(where: { $0.group.id == groupID }), !section.nodes.isEmpty else {
            return nil
        }
        let measured = section.nodes.compactMap { node -> (AnyTLSNode, Int)? in
            guard let ms = gladosLatenciesMs[node.id], ms > 0 else { return nil }
            return (node, ms)
        }
        if let best = measured.min(by: { $0.1 < $1.1 }) {
            return (best.0, best.1)
        }
        return (section.nodes[0], nil)
    }

    func selectGLaDOSGroupAutoFastest(_ groupID: String) {
        gladosError = nil
        do {
            let mode = AnyTLSSelectionMode.groupAutoFastest(groupID: groupID)
            try gladosStore.setSelectionMode(mode)
            gladosSelectionMode = mode
            syncSelectedGLaDOSNodeFromMode()
        } catch {
            gladosError = error.localizedDescription
        }
        if connected && isRunningGLaDOS,
           let target = activeGLaDOSNode,
           target.id != runtimeState?.gladosNodeID {
            beginGLaDOSSwitch(to: target, previousSettings: settings)
        }
        if gladosLatenciesMs.isEmpty && !gladosMeasuring {
            Task { await measureGLaDOSNodes() }
        }
    }

    func selectGLaDOSNode(_ node: AnyTLSNode) {
        gladosError = nil
        do {
            let mode = AnyTLSSelectionMode.pinnedNode(nodeID: node.id)
            try gladosStore.setSelectionMode(mode)
            gladosSelectionMode = mode
        } catch {
            gladosError = error.localizedDescription
        }
        var value = settings
        value.selectedGLaDOSNodeID = node.id
        do { try applySettings(value) } catch { fail(error) }
        if connected && isRunningGLaDOS && node.id != runtimeState?.gladosNodeID {
            beginGLaDOSSwitch(to: node, previousSettings: settings)
        }
    }

    private func syncSelectedGLaDOSNodeFromMode() {
        guard let target = activeGLaDOSNode else { return }
        if settings.selectedGLaDOSNodeID != target.id {
            var value = settings
            value.selectedGLaDOSNodeID = target.id
            try? applySettings(value)
        }
    }

    func measureGLaDOSNodes(nodes customNodes: [AnyTLSNode]? = nil) async {
        let nodes = customNodes ?? allGLaDOSNodes
        guard !nodes.isEmpty, !gladosMeasuring else { return }
        gladosMeasuring = true
        defer { gladosMeasuring = false }

        var nextMap = gladosLatenciesMs
        let batchSize = 8
        for start in stride(from: 0, to: nodes.count, by: batchSize) {
            let batch = Array(nodes[start..<min(start + batchSize, nodes.count)])
            let batchResults = await withTaskGroup(of: (String, Int).self) { group in
                for node in batch {
                    group.addTask {
                        let ms = await Self.probeTCPNodeLatency(host: node.server, port: node.port)
                        return (node.id, ms)
                    }
                }
                var collected: [(String, Int)] = []
                for await pair in group {
                    collected.append(pair)
                }
                return collected
            }
            for (id, ms) in batchResults {
                nextMap[id] = ms
            }
            gladosLatenciesMs = nextMap
        }
        syncSelectedGLaDOSNodeFromMode()
    }

    private static func probeTCPNodeLatency(host: String, port: Int) async -> Int {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)) else { return -1 }
        return await withCheckedContinuation { continuation in
            let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
            let queue = DispatchQueue(label: "com.dsvpn.anytls.probe.\(UUID().uuidString)")
            let start = DispatchTime.now().uptimeNanoseconds
            let lock = NSLock()
            var finished = false

            @Sendable func complete(_ value: Int) {
                lock.lock()
                defer { lock.unlock() }
                guard !finished else { return }
                finished = true
                connection.cancel()
                continuation.resume(returning: value)
            }

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    let elapsed = Int((DispatchTime.now().uptimeNanoseconds - start) / 1_000_000)
                    complete(max(1, elapsed))
                case .failed, .cancelled:
                    complete(-1)
                default:
                    break
                }
            }

            queue.asyncAfter(deadline: .now() + 2.5) {
                complete(-1)
            }
            connection.start(queue: queue)
        }
    }


    // MARK: - 1-to-1 Rule Bindings & Auto Slot Mapping

    func boundRuleIDs(for target: AnyTLSRuleTarget) -> [String] {
        splitRuleConfig.subscriptions
            .filter { gladosRuleBindings[$0.id] == target }
            .map(\.id)
    }

    func boundRuleNames(for target: AnyTLSRuleTarget) -> [String] {
        splitRuleConfig.subscriptions
            .filter { gladosRuleBindings[$0.id] == target }
            .map(\.name)
    }

    func ruleBindingDisplayLabel(forRuleID ruleID: String) -> String? {
        guard let target = gladosRuleBindings[ruleID] else { return nil }
        switch target {
        case .group(let gid):
            if let grp = gladosGroups.first(where: { $0.group.id == gid })?.group {
                return grp.name
            }
            return "AnyTLS 分组"
        case .node(let nid):
            if let node = allGLaDOSNodes.first(where: { $0.id == nid }) {
                return node.localizedDisplayName
            }
            return "AnyTLS 节点"
        }
    }

    func updateRuleBindings(for target: AnyTLSRuleTarget, selectedRuleIDs: Set<String>) {
        gladosError = nil
        let previousSlots = gladosSlotAssignments
        do {
            try gladosStore.updateRuleBindings(for: target, selectedRuleIDs: selectedRuleIDs)
            reloadGLaDOSState()
            syncRuleOutboundSlots()
            if connected && isRunningGLaDOS && gladosSlotAssignments != previousSlots,
               let active = activeGLaDOSNode {
                beginGLaDOSSwitch(to: active, previousSettings: settings)
            }
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func syncRuleOutboundSlots() {
        var nodeToSlot: [String: UInt8] = [:]
        var nextSlot: UInt8 = 1
        var slotAssignments: [UInt8: String] = [:]
        var splitChanged = false

        for idx in splitRuleConfig.subscriptions.indices {
            let sub = splitRuleConfig.subscriptions[idx]
            let resolvedNodeID: String? = {
                guard let target = gladosRuleBindings[sub.id] else { return nil }
                switch target {
                case .node(let nid):
                    return allGLaDOSNodes.first(where: { $0.id == nid })?.id
                case .group(let gid):
                    return fastestNode(inGroupID: gid)?.node.id
                }
            }()

            let desiredSlot: UInt8
            if let nodeID = resolvedNodeID {
                if let existing = nodeToSlot[nodeID] {
                    desiredSlot = existing
                } else if nextSlot <= 4 {
                    let s = nextSlot
                    nextSlot += 1
                    nodeToSlot[nodeID] = s
                    slotAssignments[s] = nodeID
                    desiredSlot = s
                } else {
                    desiredSlot = 0
                }
            } else {
                desiredSlot = 0
            }

            if splitRuleConfig.subscriptions[idx].outboundSlot != desiredSlot {
                splitRuleConfig.subscriptions[idx].outboundSlot = desiredSlot
                splitChanged = true
            }
        }

        if gladosSlotAssignments != slotAssignments {
            try? gladosStore.replaceSlotAssignments(slotAssignments)
            gladosSlotAssignments = slotAssignments
        }
        if splitChanged {
            persistAndApplySplitRules()
        }
    }

    @discardableResult
    func createGLaDOSCustomGroup(name: String, subscriptionID: String? = nil) -> AnyTLSNodeGroup? {
        gladosError = nil
        do {
            let group = try gladosStore.createCustomGroup(name: name, subscriptionID: subscriptionID)
            reloadGLaDOSState()
            return group
        } catch {
            gladosError = error.localizedDescription
            return nil
        }
    }

    func renameGLaDOSCustomGroup(id: String, name: String) {
        gladosError = nil
        do {
            try gladosStore.renameCustomGroup(id: id, name: name)
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func deleteGLaDOSCustomGroup(id: String) {
        gladosError = nil
        do {
            try gladosStore.deleteCustomGroup(id: id)
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func moveGLaDOSNode(id: String, toGroupID groupID: String?) {
        moveGLaDOSNodes(ids: [id], toGroupID: groupID)
    }

    func moveGLaDOSNodes(ids: [String], toGroupID groupID: String?) {
        gladosError = nil
        do {
            try gladosStore.moveNodes(ids: ids, toGroupID: groupID)
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func importGLaDOSSubscription(urlString: String, name: String?) async {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed), let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http" else {
            gladosError = "请输入有效的 http/https 订阅链接。"
            return
        }
        gladosImporting = true
        gladosError = nil
        defer { gladosImporting = false }
        do {
            _ = try await gladosStore.fetchAndImport(
                url: url,
                name: name?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false ? name : nil
            )
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func importGLaDOSContent(_ rawContent: String, name: String?) {
        gladosError = nil
        do {
            let cleanName = name?.trimmingCharacters(in: .whitespacesAndNewlines)
            _ = try gladosStore.importContent(
                rawContent,
                name: (cleanName?.isEmpty == false) ? cleanName : nil
            )
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func addManualAnyTLSNode(uri: String) {
        gladosError = nil
        do {
            let node = try GLaDOSSubscriptionParser.parseSingleURI(uri)
            try gladosStore.addManualNode(node)
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func refreshAllGLaDOSSubscriptionsAndMeasure() async {
        guard !gladosImporting, !gladosMeasuring else { return }
        gladosError = nil
        let subs = gladosSubscriptions
        var refreshedAny = false
        for sub in subs {
            if gladosStore.subscriptionURL(for: sub.id) != nil {
                await refreshGLaDOSSubscription(id: sub.id)
                refreshedAny = true
            }
        }
        await measureGLaDOSNodes()
        if gladosError == nil {
            message = refreshedAny ? "已刷新 AnyTLS 订阅并完成测速" : "AnyTLS 节点测速完成"
        }
    }

    func refreshGLaDOSSubscription(id: String) async {
        guard let url = gladosStore.subscriptionURL(for: id) else {
            gladosError = "该订阅为本地文本导入，未保存远程更新链接。"
            return
        }
        let existingName = gladosSubscriptions.first(where: { $0.id == id })?.name
        gladosImporting = true
        gladosError = nil
        defer { gladosImporting = false }
        do {
            _ = try await gladosStore.fetchAndImport(url: url, subscriptionID: id, name: existingName)
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
            await notifyImportantEvent(
                key: "sub_update_fail_\(id)",
                title: "AnyTLS 订阅更新失败",
                body: error.localizedDescription
            )
        }
    }

    func deleteGLaDOSNode(id: String) {
        gladosError = nil
        do {
            try gladosStore.deleteNode(id: id)
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func deleteGLaDOSSubscription(id: String) {
        gladosError = nil
        do {
            try gladosStore.deleteSubscription(id: id)
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func requestNotificationPermissionOnLaunchIfNeeded() async {
        guard offlineSettingsRoot == nil else { return }
        let center = UNUserNotificationCenter.current()
        let authSettings = await center.notificationSettings()
        if authSettings.authorizationStatus == .notDetermined {
            let granted = await notificationService.requestPermission()
            if !granted && settings.notificationSettings.isEnabled {
                var updated = settings
                updated.notificationSettings.isEnabled = false
                try? applySettings(updated)
            }
        }
    }

    func enableNotificationsAndRequestPermission() async -> Bool {
        let granted = await notificationService.requestPermission()
        if !granted {
            settings.notificationSettings.isEnabled = false
        }
        return granted
    }

    func sendTestNotification() async -> Bool {
        await notificationService.postTestNotification(settings: settings.notificationSettings)
    }

    func notifyImportantEvent(key: String, title: String, body: String, now: Date = Date()) async {
        let notif = settings.notificationSettings
        guard notif.isEnabled else { return }
        _ = await notificationService.postImportantAlert(
            key: key,
            title: title,
            body: body,
            settings: notif,
            now: now
        )
    }

    func evaluateNotificationTriggersIfNeeded(now: Date = Date()) async {
        // Periodic & traffic milestone reports removed per simplified important-event design.
    }
}

import Foundation
import Network

@MainActor
extension VPNModel {
    func reloadGLaDOSState() {
        let snap = gladosStore.snapshot
        gladosSubscriptions = snap.subscriptions
        gladosManualNodes = snap.manualNodes
        gladosSlotAssignments = snap.slotAssignments
        gladosSelectionMode = snap.selectionMode
        gladosGroups = gladosStore.resolvedGroups().map {
            GLaDOSGroupSection(group: $0.group, nodes: $0.nodes)
        }
        syncSelectedGLaDOSNodeFromMode()
    }

    var allGLaDOSNodes: [AnyTLSNode] {
        gladosSubscriptions.flatMap(\.nodes) + gladosManualNodes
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
    }

    private func syncSelectedGLaDOSNodeFromMode() {
        guard let target = activeGLaDOSNode else { return }
        if settings.selectedGLaDOSNodeID != target.id {
            var value = settings
            value.selectedGLaDOSNodeID = target.id
            try? applySettings(value)
        }
    }

    func measureGLaDOSNodes() async {
        let nodes = allGLaDOSNodes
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

    func createGLaDOSCustomGroup(name: String) {
        gladosError = nil
        do {
            _ = try gladosStore.createCustomGroup(name: name)
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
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
        gladosError = nil
        do {
            try gladosStore.moveNode(id: id, toGroupID: groupID)
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
        }
    }

    // MARK: - Legacy Slot Compatibility (SplitRulesView / Tests)

    var pinnedOutboundSlotCount: Int {
        gladosSlotAssignments.keys.filter { (1...4).contains($0) }.count
    }

    func gladosNode(forSlot slot: UInt8) -> AnyTLSNode? {
        guard (1...4).contains(slot), let nodeID = gladosSlotAssignments[slot] else { return nil }
        return allGLaDOSNodes.first { $0.id == nodeID }
    }

    func slotSummaryLabel(for slot: UInt8) -> String {
        if slot == 0 {
            return "跟随主线路 (WARP/AWG)"
        }
        if let node = gladosNode(forSlot: slot) {
            let mult = node.trafficMultiplier > 1.0 ? " · \(Int(node.trafficMultiplier))x" : ""
            return "槽位 \(slot)：\(node.localizedDisplayName)\(mult)"
        }
        return "槽位 \(slot)：未绑定节点"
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

    func assignOutboundSlot(_ slot: UInt8, nodeID: String?) {
        gladosError = nil
        do {
            try gladosStore.assignSlot(slot, nodeID: nodeID)
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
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

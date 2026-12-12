import Foundation

@MainActor
extension VPNModel {
    func reloadGLaDOSState() {
        let snap = gladosStore.snapshot
        gladosSubscriptions = snap.subscriptions
        gladosManualNodes = snap.manualNodes
        gladosSlotAssignments = snap.slotAssignments
    }

    var allGLaDOSNodes: [AnyTLSNode] {
        gladosSubscriptions.flatMap(\.nodes) + gladosManualNodes
    }

    var activeGLaDOSNode: AnyTLSNode? {
        if let id = settings.selectedGLaDOSNodeID,
           let found = allGLaDOSNodes.first(where: { $0.id == id }) {
            return found
        }
        return allGLaDOSNodes.first
    }

    func selectGLaDOSNode(_ node: AnyTLSNode) {
        var value = settings
        value.selectedGLaDOSNodeID = node.id
        do { try applySettings(value) } catch { fail(error) }
    }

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
            return "槽位 \(slot)：\(node.tag)\(mult)"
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

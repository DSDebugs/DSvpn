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

    func evaluateNotificationTriggersIfNeeded(now: Date = Date()) async {
        let notif = settings.notificationSettings
        guard notif.isEnabled, connected else { return }

        if notif.trafficMilestoneEnabled {
            let stepBytes = UInt64(max(50, notif.trafficMilestoneMB)) * 1024 * 1024
            let current = todayTrafficBytes
            if current >= lastTrafficMilestoneBytes + stepBytes {
                lastTrafficMilestoneBytes = (current / stepBytes) * stepBytes
                let mb = Double(current) / (1024.0 * 1024.0)
                let body = String(format: "今日累计流量已达 %.0f MB · 主线路 %@", mb, selected.endpoint)
                _ = await notificationService.postStatusReport(
                    title: "DSVPN 流量播报",
                    body: body,
                    settings: notif,
                    now: now
                )
                return
            }
        }

        if notif.periodicReportEnabled {
            let interval = TimeInterval(max(5, notif.periodicIntervalMinutes) * 60)
            if lastPeriodicReportAt == nil || now.timeIntervalSince(lastPeriodicReportAt!) >= interval {
                lastPeriodicReportAt = now
                let latencyText = connectionLatency.map { "\($0) ms" } ?? "--"
                let mb = Double(todayTrafficBytes) / (1024.0 * 1024.0)
                let body = String(format: "延迟 %@ · 今日已用 %.1f MB · %@ 槽位已绑定", latencyText, mb, "\(pinnedOutboundSlotCount)/4")
                _ = await notificationService.postStatusReport(
                    title: "DSVPN 连接状态",
                    body: body,
                    settings: notif,
                    now: now
                )
            }
        }
    }
}

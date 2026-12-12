import Foundation
import os

struct GLaDOSStoreSnapshot: Codable, Equatable, Sendable {
    var subscriptions: [GLaDOSSubscriptionBundle]
    var manualNodes: [AnyTLSNode]
    /// Maps OutboundPool slot (`1...4`) to `AnyTLSNode.id`. Slot 0 is always the Primary tunnel.
    var slotAssignments: [UInt8: String]
    var activeSubscriptionID: String?
    var customGroups: [AnyTLSNodeGroup] = []
    var nodeGroupOverrides: [String: String] = [:]
    var selectionMode: AnyTLSSelectionMode?
    var ruleBindings: [String: AnyTLSRuleTarget] = [:]

    enum CodingKeys: String, CodingKey {
        case subscriptions, manualNodes, slotAssignments, activeSubscriptionID
        case customGroups, nodeGroupOverrides, selectionMode, ruleBindings
    }

    init(
        subscriptions: [GLaDOSSubscriptionBundle],
        manualNodes: [AnyTLSNode],
        slotAssignments: [UInt8: String],
        activeSubscriptionID: String?,
        customGroups: [AnyTLSNodeGroup] = [],
        nodeGroupOverrides: [String: String] = [:],
        selectionMode: AnyTLSSelectionMode? = nil,
        ruleBindings: [String: AnyTLSRuleTarget] = [:]
    ) {
        self.subscriptions = subscriptions
        self.manualNodes = manualNodes
        self.slotAssignments = slotAssignments
        self.activeSubscriptionID = activeSubscriptionID
        self.customGroups = customGroups
        self.nodeGroupOverrides = nodeGroupOverrides
        self.selectionMode = selectionMode
        self.ruleBindings = ruleBindings
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        subscriptions = try c.decodeIfPresent([GLaDOSSubscriptionBundle].self, forKey: .subscriptions) ?? []
        manualNodes = try c.decodeIfPresent([AnyTLSNode].self, forKey: .manualNodes) ?? []
        slotAssignments = try c.decodeIfPresent([UInt8: String].self, forKey: .slotAssignments) ?? [:]
        activeSubscriptionID = try c.decodeIfPresent(String.self, forKey: .activeSubscriptionID)
        customGroups = try c.decodeIfPresent([AnyTLSNodeGroup].self, forKey: .customGroups) ?? []
        nodeGroupOverrides = try c.decodeIfPresent([String: String].self, forKey: .nodeGroupOverrides) ?? [:]
        selectionMode = try c.decodeIfPresent(AnyTLSSelectionMode.self, forKey: .selectionMode)
        ruleBindings = try c.decodeIfPresent([String: AnyTLSRuleTarget].self, forKey: .ruleBindings) ?? [:]
    }
}

private struct GLaDOSSecretPayload: Codable, Sendable {
    var subscriptionURLs: [String: String]
    var nodePasswords: [String: String]
}

final class GLaDOSSubscriptionStore: @unchecked Sendable {
    static let filename = "glados-subscriptions.json"
    static let secretAccount = "glados.subscriptions.secrets.v1"

    let home: URL
    private let secretStore: SecretStoring
    private let lock = OSAllocatedUnfairLock<GLaDOSStoreSnapshot>(
        initialState: GLaDOSStoreSnapshot(
            subscriptions: [],
            manualNodes: [],
            slotAssignments: [:],
            activeSubscriptionID: nil
        )
    )
    private var secretPayload = GLaDOSSecretPayload(subscriptionURLs: [:], nodePasswords: [:])

    static func defaultHomeURL() -> URL {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: AppIdentity.effectiveAppGroup)
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
    }

    init(
        home: URL = GLaDOSSubscriptionStore.defaultHomeURL(),
        secretStore: SecretStoring = KeychainSecretStore()
    ) {
        self.home = home
        self.secretStore = secretStore
        loadFromDisk()
    }

    var snapshot: GLaDOSStoreSnapshot {
        lock.withLock { $0 }
    }

    func allNodes() -> [AnyTLSNode] {
        lock.withLock { state in
            let activeID = state.activeSubscriptionID ?? state.subscriptions.first?.id
            let activeSubNodes = state.subscriptions.first(where: { $0.id == activeID })?.nodes ?? []
            return activeSubNodes + state.manualNodes
        }
    }

    func setActiveSubscription(id: String) throws {
        try lock.withLock { state in
            guard state.subscriptions.contains(where: { $0.id == id }) else { return }
            var nextState = state
            nextState.activeSubscriptionID = id
            let validIDs = Set((nextState.subscriptions.first(where: { $0.id == id })?.nodes ?? []).map(\.id) + nextState.manualNodes.map(\.id))
            if case .pinnedNode(let nid) = nextState.selectionMode, !validIDs.contains(nid) {
                nextState.selectionMode = nil
            }
            if case .groupAutoFastest(let gid) = nextState.selectionMode {
                let belongsToNewSub = gid.hasPrefix("sub:\(id):") || nextState.customGroups.contains(where: { $0.id == gid && $0.subscriptionID == id })
                if !belongsToNewSub {
                    nextState.selectionMode = nil
                }
            }
            try persistLocked(nextState, secrets: secretPayload)
            state = nextState
        }
    }

    func node(withID id: String) -> AnyTLSNode? {
        allNodes().first { $0.id == id }
    }

    func node(forSlot slot: UInt8) -> AnyTLSNode? {
        guard (1...4).contains(slot) else { return nil }
        let nodeID = lock.withLock { $0.slotAssignments[slot] }
        guard let nodeID else { return nil }
        return node(withID: nodeID)
    }

    func subscriptionURL(for id: String) -> URL? {
        lock.withLock { _ in
            guard let raw = secretPayload.subscriptionURLs[id] else { return nil }
            return URL(string: raw)
        }
    }

    @discardableResult
    func importContent(
        _ content: String,
        subscriptionID: String? = nil,
        name: String? = nil,
        subscriptionURL: URL? = nil,
        formatHint: GLaDOSSubscriptionFormat? = nil,
        userinfoHeader: String? = nil
    ) throws -> GLaDOSSubscriptionBundle {
        let targetID = subscriptionID ?? UUID().uuidString
        let bundle = try GLaDOSSubscriptionParser.parse(
            text: content,
            subscriptionID: targetID,
            subscriptionName: name,
            formatHint: formatHint,
            userinfoHeader: userinfoHeader
        )

        try lock.withLock { state in
            var nextState = state
            var nextSecrets = secretPayload

            if let idx = nextState.subscriptions.firstIndex(where: { $0.id == targetID }) {
                nextState.subscriptions[idx] = bundle
            } else {
                nextState.subscriptions.append(bundle)
            }
            if nextState.activeSubscriptionID == nil {
                nextState.activeSubscriptionID = bundle.id
            }
            if let urlStr = subscriptionURL?.absoluteString {
                nextSecrets.subscriptionURLs[bundle.id] = urlStr
            }
            for node in bundle.nodes where !node.password.isEmpty {
                nextSecrets.nodePasswords[node.id] = node.password
            }
            pruneDanglingSlotsLocked(&nextState)
            try persistLocked(nextState, secrets: nextSecrets)

            state = nextState
            secretPayload = nextSecrets
        }
        return bundle
    }

    func fetchAndImport(
        url: URL,
        subscriptionID: String? = nil,
        name: String? = nil,
        session: URLSession = .shared
    ) async throws -> GLaDOSSubscriptionBundle {
        var req = URLRequest(url: url)
        req.timeoutInterval = 20
        req.setValue("clash.meta/1.18.0", forHTTPHeaderField: "User-Agent")

        let (data, response) = try await session.data(for: req)
        let http = response as? HTTPURLResponse
        if let code = http?.statusCode, !(200...299).contains(code) {
            throw NSError(
                domain: "GLaDOSSubscriptionStore",
                code: code,
                userInfo: [NSLocalizedDescriptionKey: "订阅请求失败 (HTTP \(code))"]
            )
        }
        let userinfo = http?.value(forHTTPHeaderField: "Subscription-Userinfo")
        guard let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .ascii) else {
            throw GLaDOSParserError.unrecognizedFormat
        }
        return try importContent(
            text,
            subscriptionID: subscriptionID,
            name: name,
            subscriptionURL: url,
            userinfoHeader: userinfo
        )
    }

    func addManualNode(_ node: AnyTLSNode) throws {
        try lock.withLock { state in
            var nextState = state
            var nextSecrets = secretPayload

            if let idx = nextState.manualNodes.firstIndex(where: { $0.id == node.id }) {
                nextState.manualNodes[idx] = node
            } else {
                nextState.manualNodes.append(node)
            }
            if !node.password.isEmpty {
                nextSecrets.nodePasswords[node.id] = node.password
            }
            try persistLocked(nextState, secrets: nextSecrets)

            state = nextState
            secretPayload = nextSecrets
        }
    }

    func deleteNode(id: String) throws {
        try lock.withLock { state in
            var nextState = state
            var nextSecrets = secretPayload

            for idx in nextState.subscriptions.indices {
                nextState.subscriptions[idx].nodes.removeAll { $0.id == id }
            }
            nextState.manualNodes.removeAll { $0.id == id }
            nextSecrets.nodePasswords.removeValue(forKey: id)
            pruneDanglingSlotsLocked(&nextState)
            try persistLocked(nextState, secrets: nextSecrets)

            state = nextState
            secretPayload = nextSecrets
        }
    }

    func deleteSubscription(id: String) throws {
        try lock.withLock { state in
            var nextState = state
            var nextSecrets = secretPayload

            let removedNodeIDs = nextState.subscriptions.first(where: { $0.id == id })?.nodes.map(\.id) ?? []
            nextState.subscriptions.removeAll { $0.id == id }
            nextSecrets.subscriptionURLs.removeValue(forKey: id)
            for nodeID in removedNodeIDs {
                nextSecrets.nodePasswords.removeValue(forKey: nodeID)
            }
            if nextState.activeSubscriptionID == id {
                nextState.activeSubscriptionID = nextState.subscriptions.first?.id
            }
            let removedCustomGroupIDs = Set(
                nextState.customGroups.filter { $0.subscriptionID == id }.map(\.id)
            )
            nextState.customGroups.removeAll { $0.subscriptionID == id }
            let subPrefix = "sub:\(id):"
            nextState.ruleBindings = nextState.ruleBindings.filter { _, target in
                if case .group(let gid) = target {
                    return !removedCustomGroupIDs.contains(gid) && !gid.hasPrefix(subPrefix)
                }
                return true
            }
            if case .groupAutoFastest(let gid) = nextState.selectionMode,
               (removedCustomGroupIDs.contains(gid) || gid.hasPrefix(subPrefix)) {
                nextState.selectionMode = nil
            }
            pruneDanglingSlotsLocked(&nextState)
            try persistLocked(nextState, secrets: nextSecrets)

            state = nextState
            secretPayload = nextSecrets
        }
    }

    func assignSlot(_ slot: UInt8, nodeID: String?) throws {
        guard (1...4).contains(slot) else { return }
        try lock.withLock { state in
            var nextState = state
            if let nodeID {
                let allIDs = Set(nextState.subscriptions.flatMap(\.nodes).map(\.id) + nextState.manualNodes.map(\.id))
                if allIDs.contains(nodeID) {
                    nextState.slotAssignments[slot] = nodeID
                }
            } else {
                nextState.slotAssignments.removeValue(forKey: slot)
            }
            try persistLocked(nextState, secrets: secretPayload)

            state = nextState
        }
    }

    func buildRustOutboundSlots() -> [RustOutboundSlotConfig] {
        lock.withLock { state in
            let activeID = state.activeSubscriptionID ?? state.subscriptions.first?.id
            let activeSubNodes = state.subscriptions.first(where: { $0.id == activeID })?.nodes ?? []
            let nodesByID = Dictionary(
                (activeSubNodes + state.manualNodes).map { ($0.id, $0) },
                uniquingKeysWith: { first, _ in first }
            )
            var configs: [RustOutboundSlotConfig] = []
            for slot in UInt8(1)...UInt8(4) {
                guard let nodeID = state.slotAssignments[slot], let node = nodesByID[nodeID] else {
                    continue
                }
                configs.append(
                    RustOutboundSlotConfig(
                        slot: slot,
                        id: node.id,
                        label: node.tag,
                        kind: "anytls",
                        server: node.server,
                        port: UInt16(clamping: node.port),
                        password: node.password,
                        sni: node.sni,
                        alpn: node.alpn,
                        insecure: node.insecure,
                        udp: node.udp,
                        idleCheckSecs: UInt64(max(1, node.keepaliveCheckIntervalSeconds)),
                        idleTimeoutSecs: UInt64(max(1, node.keepaliveTimeoutSeconds)),
                        minIdleSession: UInt32(max(0, node.minIdleSession))
                    )
                )
            }
            return configs
        }
    }

    // MARK: - Persistence

    private var fileURL: URL {
        home.appendingPathComponent(Self.filename)
    }

    @discardableResult
    func createCustomGroup(name: String, subscriptionID: String? = nil) throws -> AnyTLSNodeGroup {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw NSError(domain: "GLaDOSSubscriptionStore", code: 1, userInfo: [NSLocalizedDescriptionKey: "分组名称不能为空。"])
        }
        return try lock.withLock { state in
            var nextState = state
            let targetSubID = subscriptionID ?? nextState.subscriptions.first?.id ?? AnyTLSNode.manualScopeID
            let group = AnyTLSNodeGroup(
                id: "custom:\(UUID().uuidString)",
                name: trimmed,
                isSystem: false,
                regionCode: nil,
                sortOrder: 500 + nextState.customGroups.count,
                subscriptionID: targetSubID
            )
            nextState.customGroups.append(group)
            try persistLocked(nextState, secrets: secretPayload)
            state = nextState
            return group
        }
    }

    func renameCustomGroup(id: String, name: String) throws {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        try lock.withLock { state in
            var nextState = state
            guard let idx = nextState.customGroups.firstIndex(where: { $0.id == id }) else { return }
            nextState.customGroups[idx].name = trimmed
            try persistLocked(nextState, secrets: secretPayload)
            state = nextState
        }
    }

    func deleteCustomGroup(id: String) throws {
        try lock.withLock { state in
            var nextState = state
            nextState.customGroups.removeAll { $0.id == id }
            nextState.nodeGroupOverrides = nextState.nodeGroupOverrides.filter { $0.value != id }
            if case .groupAutoFastest(let gid) = nextState.selectionMode, gid == id {
                nextState.selectionMode = nil
            }
            nextState.ruleBindings = nextState.ruleBindings.filter {
                if case .group(let gid) = $0.value { return gid != id }
                return true
            }
            try persistLocked(nextState, secrets: secretPayload)
            state = nextState
        }
    }

    func moveNode(id: String, toGroupID groupID: String?) throws {
        try moveNodes(ids: [id], toGroupID: groupID)
    }

    func moveNodes(ids: [String], toGroupID groupID: String?) throws {
        guard !ids.isEmpty else { return }
        try lock.withLock { state in
            var nextState = state
            for id in ids {
                if let groupID {
                    nextState.nodeGroupOverrides[id] = groupID
                } else {
                    nextState.nodeGroupOverrides.removeValue(forKey: id)
                }
            }
            try persistLocked(nextState, secrets: secretPayload)
            state = nextState
        }
    }

    func updateRuleBindings(for target: AnyTLSRuleTarget, selectedRuleIDs: Set<String>) throws {
        try lock.withLock { state in
            var nextState = state
            // Remove previous bindings pointing to this target if unselected
            nextState.ruleBindings = nextState.ruleBindings.filter { ruleID, existingTarget in
                if existingTarget == target {
                    return selectedRuleIDs.contains(ruleID)
                }
                return true
            }
            // Assign/transfer selected rules strictly 1-to-1 to this target
            for ruleID in selectedRuleIDs {
                nextState.ruleBindings[ruleID] = target
            }
            try persistLocked(nextState, secrets: secretPayload)
            state = nextState
        }
    }

    func replaceSlotAssignments(_ assignments: [UInt8: String]) throws {
        try lock.withLock { state in
            var nextState = state
            nextState.slotAssignments = assignments.filter { (1...4).contains($0.key) }
            try persistLocked(nextState, secrets: secretPayload)
            state = nextState
        }
    }

    func setSelectionMode(_ mode: AnyTLSSelectionMode?) throws {
        try lock.withLock { state in
            var nextState = state
            nextState.selectionMode = mode
            try persistLocked(nextState, secrets: secretPayload)
            state = nextState
        }
    }

    struct ResolvedSubscriptionSection {
        let scopeID: String
        let title: String
        let isManual: Bool
        let groups: [(group: AnyTLSNodeGroup, nodes: [AnyTLSNode])]
    }

    func resolvedSubscriptionSections() -> [ResolvedSubscriptionSection] {
        lock.withLock { state in
            let activeID = state.activeSubscriptionID ?? state.subscriptions.first?.id
            let activeSubs = state.subscriptions.filter { $0.id == activeID }
            var scopes: [(scopeID: String, title: String, isManual: Bool, nodes: [AnyTLSNode])] = activeSubs.map { sub in
                let trimmed = sub.name.trimmingCharacters(in: .whitespacesAndNewlines)
                return (
                    scopeID: sub.id,
                    title: trimmed.isEmpty ? "AnyTLS 订阅" : trimmed,
                    isManual: false,
                    nodes: sub.nodes
                )
            }
            if !state.manualNodes.isEmpty {
                scopes.append((
                    scopeID: AnyTLSNode.manualScopeID,
                    title: "自建 / 手动节点",
                    isManual: true,
                    nodes: state.manualNodes
                ))
            }

            let firstScopeID = scopes.first?.scopeID
            return scopes.map { scope in
                let scopeCustomGroups: [AnyTLSNodeGroup] = state.customGroups.filter { grp in
                    if let subID = grp.subscriptionID {
                        return subID == scope.scopeID
                    }
                    // Legacy global custom group migration: attach to first scope
                    return scope.scopeID == firstScopeID
                }
                let customByID = Dictionary(uniqueKeysWithValues: scopeCustomGroups.map { ($0.id, $0) })

                var buckets: [String: [AnyTLSNode]] = [:]
                var systemGroups: [String: AnyTLSNodeGroup] = [:]

                for node in scope.nodes {
                    let overrideID = state.nodeGroupOverrides[node.id]
                    let scopedPendingID = AnyTLSNode.scopedPendingGroupID(scopeID: scope.scopeID)
                    let regionPrefix = "sub:\(scope.scopeID):region:"

                    let targetGroupID: String
                    if let overrideID, customByID[overrideID] != nil {
                        targetGroupID = overrideID
                    } else if let overrideID, overrideID == scopedPendingID || overrideID == AnyTLSNode.pendingGroupID {
                        targetGroupID = scopedPendingID
                    } else if let overrideID, overrideID.hasPrefix(regionPrefix) {
                        targetGroupID = overrideID
                    } else if let overrideID, overrideID.hasPrefix("region:") {
                        let code = String(overrideID.dropFirst("region:".count))
                        targetGroupID = AnyTLSNode.scopedRegionGroupID(scopeID: scope.scopeID, regionCode: code)
                    } else if let code = node.effectiveRegionCode {
                        targetGroupID = AnyTLSNode.scopedRegionGroupID(scopeID: scope.scopeID, regionCode: code)
                    } else {
                        targetGroupID = scopedPendingID
                    }

                    if targetGroupID.hasPrefix(regionPrefix) {
                        let code = String(targetGroupID.dropFirst(regionPrefix.count))
                        if systemGroups[targetGroupID] == nil {
                            systemGroups[targetGroupID] = AnyTLSNodeGroup(
                                id: targetGroupID,
                                name: AnyTLSNode.regionDisplayName(for: code),
                                isSystem: true,
                                regionCode: code,
                                sortOrder: AnyTLSNode.regionSortOrder(for: code),
                                subscriptionID: scope.scopeID
                            )
                        }
                    } else if targetGroupID == scopedPendingID {
                        systemGroups[targetGroupID] = AnyTLSNodeGroup.pendingGroup(scopeID: scope.scopeID)
                    }

                    buckets[targetGroupID, default: []].append(node)
                }

                var orderedGroups: [AnyTLSNodeGroup] = []
                orderedGroups.append(contentsOf: systemGroups.values.filter { !$0.isPendingGroup }.sorted {
                    if $0.sortOrder != $1.sortOrder { return $0.sortOrder < $1.sortOrder }
                    return $0.name < $1.name
                })
                orderedGroups.append(contentsOf: scopeCustomGroups.sorted { $0.sortOrder < $1.sortOrder })
                let scopedPendingID = AnyTLSNode.scopedPendingGroupID(scopeID: scope.scopeID)
                if systemGroups[scopedPendingID] != nil || !(buckets[scopedPendingID] ?? []).isEmpty {
                    orderedGroups.append(AnyTLSNodeGroup.pendingGroup(scopeID: scope.scopeID))
                }

                let resolved = orderedGroups.map { grp in
                    (group: grp, nodes: buckets[grp.id] ?? [])
                }
                return ResolvedSubscriptionSection(
                    scopeID: scope.scopeID,
                    title: scope.title,
                    isManual: scope.isManual,
                    groups: resolved
                )
            }
        }
    }

    func resolvedGroups() -> [(group: AnyTLSNodeGroup, nodes: [AnyTLSNode])] {
        resolvedSubscriptionSections().flatMap(\.groups)
    }

    private func pruneDanglingSlotsLocked(_ state: inout GLaDOSStoreSnapshot) {
        let activeID = state.activeSubscriptionID ?? state.subscriptions.first?.id
        let activeSubNodes = state.subscriptions.first(where: { $0.id == activeID })?.nodes ?? []
        let validIDs = Set(activeSubNodes.map(\.id) + state.manualNodes.map(\.id))
        state.slotAssignments = state.slotAssignments.filter { slot, nodeID in
            (1...4).contains(slot) && validIDs.contains(nodeID)
        }
        state.nodeGroupOverrides = state.nodeGroupOverrides.filter { validIDs.contains($0.key) }
        if case .pinnedNode(let nid) = state.selectionMode, !validIDs.contains(nid) {
            state.selectionMode = nil
        }
        state.ruleBindings = state.ruleBindings.filter { _, target in
            if case .node(let nid) = target {
                return validIDs.contains(nid)
            }
            return true
        }
    }

    private func persistLocked(_ state: GLaDOSStoreSnapshot, secrets: GLaDOSSecretPayload) throws {
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)

        // Redact passwords from disk JSON; store all secrets in SecretStoring first so disk/state stay atomic.
        var sanitized = state
        sanitized.subscriptions = state.subscriptions.map { sub in
            var copy = sub
            copy.nodes = sub.nodes.map { $0.redactedForDisk() }
            return copy
        }
        sanitized.manualNodes = state.manualNodes.map { $0.redactedForDisk() }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let diskData = try encoder.encode(sanitized)
        let secretData = try encoder.encode(secrets)

        try secretStore.writeSecret(secretData, account: Self.secretAccount)
        try diskData.write(to: fileURL, options: .atomic)
    }

    private func loadFromDisk() {
        lock.withLock { state in
            if let secretData = try? secretStore.readSecret(account: Self.secretAccount),
               let decodedSecrets = try? JSONDecoder().decode(GLaDOSSecretPayload.self, from: secretData) {
                secretPayload = decodedSecrets
            }

            guard let data = try? Data(contentsOf: fileURL),
                  var decoded = try? JSONDecoder().decode(GLaDOSStoreSnapshot.self, from: data) else {
                return
            }

            for idx in decoded.subscriptions.indices {
                for nIdx in decoded.subscriptions[idx].nodes.indices {
                    let id = decoded.subscriptions[idx].nodes[nIdx].id
                    if let pw = secretPayload.nodePasswords[id] {
                        decoded.subscriptions[idx].nodes[nIdx].password = pw
                    }
                }
            }
            for nIdx in decoded.manualNodes.indices {
                let id = decoded.manualNodes[nIdx].id
                if let pw = secretPayload.nodePasswords[id] {
                    decoded.manualNodes[nIdx].password = pw
                }
            }
            pruneDanglingSlotsLocked(&decoded)
            state = decoded
        }
    }
}

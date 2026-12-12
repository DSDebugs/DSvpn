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

    enum CodingKeys: String, CodingKey {
        case subscriptions, manualNodes, slotAssignments, activeSubscriptionID
        case customGroups, nodeGroupOverrides, selectionMode
    }

    init(
        subscriptions: [GLaDOSSubscriptionBundle],
        manualNodes: [AnyTLSNode],
        slotAssignments: [UInt8: String],
        activeSubscriptionID: String?,
        customGroups: [AnyTLSNodeGroup] = [],
        nodeGroupOverrides: [String: String] = [:],
        selectionMode: AnyTLSSelectionMode? = nil
    ) {
        self.subscriptions = subscriptions
        self.manualNodes = manualNodes
        self.slotAssignments = slotAssignments
        self.activeSubscriptionID = activeSubscriptionID
        self.customGroups = customGroups
        self.nodeGroupOverrides = nodeGroupOverrides
        self.selectionMode = selectionMode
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
            let subNodes = state.subscriptions.flatMap(\.nodes)
            return subNodes + state.manualNodes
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
            let nodesByID = Dictionary(
                (state.subscriptions.flatMap(\.nodes) + state.manualNodes).map { ($0.id, $0) },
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
    func createCustomGroup(name: String) throws -> AnyTLSNodeGroup {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw NSError(domain: "GLaDOSSubscriptionStore", code: 1, userInfo: [NSLocalizedDescriptionKey: "分组名称不能为空。"])
        }
        return try lock.withLock { state in
            var nextState = state
            let group = AnyTLSNodeGroup(
                id: "custom:\(UUID().uuidString)",
                name: trimmed,
                isSystem: false,
                regionCode: nil,
                sortOrder: 500 + nextState.customGroups.count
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
            try persistLocked(nextState, secrets: secretPayload)
            state = nextState
        }
    }

    func moveNode(id: String, toGroupID groupID: String?) throws {
        try lock.withLock { state in
            var nextState = state
            if let groupID {
                nextState.nodeGroupOverrides[id] = groupID
            } else {
                nextState.nodeGroupOverrides.removeValue(forKey: id)
            }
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

    func resolvedGroups() -> [(group: AnyTLSNodeGroup, nodes: [AnyTLSNode])] {
        lock.withLock { state in
            let nodes = state.subscriptions.flatMap(\.nodes) + state.manualNodes
            let customByID = Dictionary(uniqueKeysWithValues: state.customGroups.map { ($0.id, $0) })

            var buckets: [String: [AnyTLSNode]] = [:]
            var systemGroups: [String: AnyTLSNodeGroup] = [:]

            for node in nodes {
                let overrideID = state.nodeGroupOverrides[node.id]
                let targetGroupID: String
                if let overrideID, (overrideID == AnyTLSNode.pendingGroupID || overrideID.hasPrefix("region:") || customByID[overrideID] != nil) {
                    targetGroupID = overrideID
                } else {
                    targetGroupID = node.defaultGroupID
                }

                if targetGroupID.hasPrefix("region:") {
                    let code = String(targetGroupID.dropFirst("region:".count))
                    if systemGroups[targetGroupID] == nil {
                        systemGroups[targetGroupID] = AnyTLSNodeGroup(
                            id: targetGroupID,
                            name: "\(AnyTLSNode.regionDisplayName(for: code))节点",
                            isSystem: true,
                            regionCode: code,
                            sortOrder: AnyTLSNode.regionSortOrder(for: code)
                        )
                    }
                } else if targetGroupID == AnyTLSNode.pendingGroupID {
                    systemGroups[targetGroupID] = AnyTLSNodeGroup.pendingGroup
                }

                buckets[targetGroupID, default: []].append(node)
            }

            var orderedGroups: [AnyTLSNodeGroup] = []
            orderedGroups.append(contentsOf: systemGroups.values.filter { $0.id != AnyTLSNode.pendingGroupID }.sorted {
                if $0.sortOrder != $1.sortOrder { return $0.sortOrder < $1.sortOrder }
                return $0.name < $1.name
            })
            orderedGroups.append(contentsOf: state.customGroups.sorted { $0.sortOrder < $1.sortOrder })
            if systemGroups[AnyTLSNode.pendingGroupID] != nil || !(buckets[AnyTLSNode.pendingGroupID] ?? []).isEmpty {
                orderedGroups.append(AnyTLSNodeGroup.pendingGroup)
            }

            return orderedGroups.map { grp in
                (group: grp, nodes: buckets[grp.id] ?? [])
            }
        }
    }

    private func pruneDanglingSlotsLocked(_ state: inout GLaDOSStoreSnapshot) {
        let validIDs = Set(state.subscriptions.flatMap(\.nodes).map(\.id) + state.manualNodes.map(\.id))
        state.slotAssignments = state.slotAssignments.filter { slot, nodeID in
            (1...4).contains(slot) && validIDs.contains(nodeID)
        }
        state.nodeGroupOverrides = state.nodeGroupOverrides.filter { validIDs.contains($0.key) }
        if case .pinnedNode(let nid) = state.selectionMode, !validIDs.contains(nid) {
            state.selectionMode = nil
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

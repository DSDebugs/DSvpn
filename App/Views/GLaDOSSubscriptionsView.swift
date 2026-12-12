import SwiftUI

struct GLaDOSSubscriptionsView: View {
    var model: VPNModel

    @Environment(\.colorScheme) private var colorScheme
    @State private var expandedSubIDs: Set<String> = []
    @State private var expandedGroupIDs: Set<String> = []
    @State private var newGroupTargetSub: VPNModel.GLaDOSSubscriptionGroupSection?
    @State private var newGroupName = ""
    @State private var renamingGroup: AnyTLSNodeGroup?
    @State private var renameGroupText = ""
    @State private var pendingDeleteGroup: AnyTLSNodeGroup?
    @State private var pendingDeleteNode: AnyTLSNode?
    @State private var bindingContext: RuleBindingSheetContext?
    @State private var batchAddContext: BatchAddNodesContext?

    private var isDark: Bool { colorScheme == .dark }

    private struct RuleBindingSheetContext: Identifiable {
        let target: AnyTLSRuleTarget
        let title: String
        var id: String { target.id }
    }

    private struct BatchAddNodesContext: Identifiable {
        let subscriptionScopeID: String
        let subscriptionTitle: String
        let targetGroup: AnyTLSNodeGroup
        var id: String { "\(subscriptionScopeID):\(targetGroup.id)" }
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()
            mainScrollContent
        }
        .navigationTitle("节点与分组")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            model.reloadGLaDOSState()
            if expandedSubIDs.isEmpty, let firstSub = model.gladosSubscriptionSections.first {
                expandedSubIDs.insert(firstSub.scopeID)
                if expandedGroupIDs.isEmpty, let firstGroup = firstSub.groups.first {
                    expandedGroupIDs.insert(firstGroup.id)
                }
            }
        }
        .alert(
            "新建自定义分组",
            isPresented: Binding(
                get: { newGroupTargetSub != nil },
                set: { if !$0 { newGroupTargetSub = nil } }
            ),
            presenting: newGroupTargetSub
        ) { sub in
            TextField("例如：流媒体专用 / 日常低倍率", text: $newGroupName)
            Button("取消", role: .cancel) { newGroupTargetSub = nil }
            Button("创建") {
                let name = newGroupName
                let scopeID = sub.scopeID
                let title = sub.title
                newGroupTargetSub = nil
                if let created = model.createGLaDOSCustomGroup(name: name, subscriptionID: scopeID) {
                    expandedSubIDs.insert(scopeID)
                    expandedGroupIDs.insert(created.id)
                    batchAddContext = BatchAddNodesContext(
                        subscriptionScopeID: scopeID,
                        subscriptionTitle: title,
                        targetGroup: created
                    )
                }
            }
        } message: { sub in
            Text("将在「\(sub.title)」下创建独立分组，创建后可立即勾选迁入节点。")
        }
        .alert(
            "重命名分组",
            isPresented: Binding(
                get: { renamingGroup != nil },
                set: { if !$0 { renamingGroup = nil } }
            ),
            presenting: renamingGroup
        ) { grp in
            TextField("分组名称", text: $renameGroupText)
            Button("取消", role: .cancel) { renamingGroup = nil }
            Button("保存") {
                model.renameGLaDOSCustomGroup(id: grp.id, name: renameGroupText)
                renamingGroup = nil
            }
        }
        .alert(
            "删除自定义分组",
            isPresented: Binding(
                get: { pendingDeleteGroup != nil },
                set: { if !$0 { pendingDeleteGroup = nil } }
            ),
            presenting: pendingDeleteGroup
        ) { grp in
            Button("取消", role: .cancel) { pendingDeleteGroup = nil }
            Button("删除", role: .destructive) {
                model.deleteGLaDOSCustomGroup(id: grp.id)
                pendingDeleteGroup = nil
            }
        } message: { grp in
            Text("删除分组「\(grp.name)」后，组内节点将恢复按国家自动分组或待定分组。")
        }
        .alert(
            "确认删除节点",
            isPresented: Binding(
                get: { pendingDeleteNode != nil },
                set: { if !$0 { pendingDeleteNode = nil } }
            ),
            presenting: pendingDeleteNode
        ) { node in
            Button("取消", role: .cancel) { pendingDeleteNode = nil }
            Button("删除", role: .destructive) {
                model.deleteGLaDOSNode(id: node.id)
                pendingDeleteNode = nil
            }
        } message: { node in
            Text("确定删除节点「\(node.localizedDisplayName)」吗？")
        }
        .sheet(item: $bindingContext) { ctx in
            AnyTLSRuleBindingSheet(model: model, target: ctx.target, targetTitle: ctx.title)
                .preferredColorScheme(model.settings.theme.colorScheme)
        }
        .sheet(item: $batchAddContext) { ctx in
            BatchAddNodesSheet(
                model: model,
                subscriptionScopeID: ctx.subscriptionScopeID,
                subscriptionTitle: ctx.subscriptionTitle,
                targetGroup: ctx.targetGroup
            )
            .preferredColorScheme(model.settings.theme.colorScheme)
        }
        .preferredColorScheme(model.settings.theme.colorScheme)
    }

    private var mainScrollContent: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if let err = model.gladosError, !err.isEmpty {
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .padding(.horizontal, 6)
                }

                if model.gladosSubscriptionSections.isEmpty {
                    emptyStateView
                } else {
                    Text("按订阅独立管理分组 · 共 \(model.gladosSubscriptionSections.count) 个订阅")
                        .font(.caption)
                        .foregroundStyle(Color(.secondaryLabel))
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.top, 2)

                    ForEach(model.gladosSubscriptionSections) { subSection in
                        subscriptionCard(subSection)
                    }

                    Text("点击订阅展开独立分组，点击分组右侧可绑定分流规则或移入节点")
                        .font(.caption2)
                        .foregroundStyle(Color(.tertiaryLabel))
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.top, 4)
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 10)
            .padding(.bottom, 28)
        }
        .scrollIndicators(.hidden)
    }

    private var emptyStateView: some View {
        VStack(spacing: 12) {
            Image(systemName: "rectangle.3.group")
                .font(.title2)
                .foregroundStyle(DSTheme.sapphire)
            Text("暂无 AnyTLS 订阅")
                .font(.subheadline.weight(.semibold))
            Text("请先在「订阅管理」导入订阅链接或单条节点，导入后即可按订阅独立分组与绑定分流规则。")
                .font(.caption)
                .foregroundStyle(Color(.secondaryLabel))
                .multilineTextAlignment(.center)
            NavigationLink {
                AnyTLSSubscriptionsManageView(model: model)
            } label: {
                Text("前往订阅管理")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .background(Capsule().fill(DSTheme.sapphire))
            }
            .buttonStyle(.plain)
        }
        .frame(maxWidth: .infinity)
        .padding(24)
        .background(SettingsBentoCardSurface())
    }

    // MARK: - Level 1: Subscription Card

    private func subscriptionCard(_ subSection: VPNModel.GLaDOSSubscriptionGroupSection) -> some View {
        let isExpanded = expandedSubIDs.contains(subSection.scopeID)

        return VStack(spacing: 0) {
            HStack(spacing: 12) {
                Button {
                    withAnimation(.spring(response: 0.25, dampingFraction: 0.86)) {
                        if isExpanded {
                            expandedSubIDs.remove(subSection.scopeID)
                        } else {
                            expandedSubIDs.insert(subSection.scopeID)
                        }
                    }
                } label: {
                    HStack(spacing: 12) {
                        SettingsGlassBadge(
                            systemName: subSection.isManual ? "server.rack" : "antenna.radiowaves.left.and.right",
                            tint: subSection.isManual ? .indigo : DSTheme.emerald
                        )

                        VStack(alignment: .leading, spacing: 2) {
                            Text(subSection.title)
                                .font(.body.weight(.semibold))
                                .foregroundStyle(Color(.label))
                                .lineLimit(1)
                            Text("\(subSection.groups.count) 个分组 · \(subSection.totalNodeCount) 个节点")
                                .font(.caption)
                                .foregroundStyle(Color(.secondaryLabel))
                                .monospacedDigit()
                        }

                        Spacer(minLength: 6)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if isExpanded {
                    Button {
                        newGroupName = ""
                        newGroupTargetSub = subSection
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "plus")
                                .font(.caption2.weight(.bold))
                            Text("新建分组")
                                .font(.caption.weight(.semibold))
                        }
                        .foregroundStyle(Color(.label))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(
                            Capsule()
                                .fill(isDark ? Color.white.opacity(0.12) : Color(.tertiarySystemFill))
                                .overlay(
                                    Capsule()
                                        .strokeBorder(Color.white.opacity(isDark ? 0.16 : 0), lineWidth: 0.75)
                                )
                        )
                    }
                    .buttonStyle(.plain)
                }

                Button {
                    withAnimation(.spring(response: 0.25, dampingFraction: 0.86)) {
                        if isExpanded {
                            expandedSubIDs.remove(subSection.scopeID)
                        } else {
                            expandedSubIDs.insert(subSection.scopeID)
                        }
                    }
                } label: {
                    Image(systemName: isExpanded ? "chevron.up" : "chevron.down")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Color(.secondaryLabel))
                        .padding(.leading, 2)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)

            if isExpanded {
                SettingsHairlineDivider(leading: 16)

                VStack(spacing: 10) {
                    ForEach(subSection.groups) { groupSection in
                        nestedGroupCard(groupSection, in: subSection)
                    }
                }
                .padding(12)
            }
        }
        .background(SettingsBentoCardSurface())
    }

    // MARK: - Level 2: Subscription-Scoped Group Card

    private func nestedGroupCard(
        _ section: VPNModel.GLaDOSGroupSection,
        in subSection: VPNModel.GLaDOSSubscriptionGroupSection
    ) -> some View {
        let group = section.group
        let isExpanded = expandedGroupIDs.contains(group.id)
        let groupRules = model.boundRuleNames(for: .group(id: group.id))

        return VStack(spacing: 0) {
            HStack(spacing: 10) {
                Button {
                    withAnimation(.spring(response: 0.25, dampingFraction: 0.86)) {
                        if isExpanded {
                            expandedGroupIDs.remove(group.id)
                        } else {
                            expandedGroupIDs.insert(group.id)
                        }
                    }
                } label: {
                    HStack(spacing: 10) {
                        groupBadge(for: group)

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text("\(group.name) · \(section.nodes.count) 节点")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(Color(.label))
                                    .lineLimit(1)

                                if !group.isSystem {
                                    Text("自定义")
                                        .font(.caption2.weight(.medium))
                                        .foregroundStyle(Color(.secondaryLabel))
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1.5)
                                        .background(
                                            Capsule()
                                                .fill(isDark ? Color.white.opacity(0.10) : Color(.tertiarySystemFill))
                                        )
                                }
                            }

                            if !groupRules.isEmpty {
                                Text("分流：\(groupRules.joined(separator: " / "))")
                                    .font(.caption2.weight(.medium))
                                    .foregroundStyle(.purple)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(Capsule().fill(Color.purple.opacity(isDark ? 0.20 : 0.12)))
                                    .lineLimit(1)
                            } else {
                                Text("默认跟随主线路")
                                    .font(.caption2)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                            }
                        }

                        Spacer(minLength: 4)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Button {
                    bindingContext = RuleBindingSheetContext(
                        target: .group(id: group.id),
                        title: "\(subSection.title) · \(group.name)"
                    )
                } label: {
                    Label("规则", systemImage: "link")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.purple)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(
                            Capsule()
                                .fill(Color.purple.opacity(isDark ? 0.20 : 0.12))
                        )
                }
                .buttonStyle(.plain)

                if !group.isSystem {
                    Menu {
                        Button {
                            batchAddContext = BatchAddNodesContext(
                                subscriptionScopeID: subSection.scopeID,
                                subscriptionTitle: subSection.title,
                                targetGroup: group
                            )
                        } label: {
                            Label("添加节点", systemImage: "plus.circle")
                        }
                        Button {
                            renameGroupText = group.name
                            renamingGroup = group
                        } label: {
                            Label("重命名分组", systemImage: "pencil")
                        }
                        Divider()
                        Button(role: .destructive) {
                            pendingDeleteGroup = group
                        } label: {
                            Label("删除分组", systemImage: "trash")
                        }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                            .font(.subheadline)
                            .foregroundStyle(Color(.secondaryLabel))
                    }
                }

                Button {
                    withAnimation(.spring(response: 0.25, dampingFraction: 0.86)) {
                        if isExpanded {
                            expandedGroupIDs.remove(group.id)
                        } else {
                            expandedGroupIDs.insert(group.id)
                        }
                    }
                } label: {
                    Image(systemName: isExpanded ? "chevron.up" : "chevron.down")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Color(.secondaryLabel))
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 11)

            // Level 3: Nodes inside this group
            if isExpanded {
                if section.nodes.isEmpty {
                    Divider().padding(.leading, 12)
                    VStack(spacing: 8) {
                        Text("该分组暂无节点")
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))

                        Button {
                            batchAddContext = BatchAddNodesContext(
                                subscriptionScopeID: subSection.scopeID,
                                subscriptionTitle: subSection.title,
                                targetGroup: group
                            )
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "plus.circle.fill")
                                Text("添加节点")
                            }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 7)
                            .background(Capsule().fill(DSTheme.sapphire))
                        }
                        .buttonStyle(.plain)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 14)
                } else {
                    ForEach(section.nodes) { node in
                        Divider().padding(.leading, 12)
                        nodeRow(node, currentGroup: group, in: subSection)
                    }
                }
            }
        }
        .background(
            RoundedRectangle(cornerRadius: 15, style: .continuous)
                .fill(isDark ? Color.white.opacity(0.045) : Color(.secondarySystemGroupedBackground))
                .overlay(
                    RoundedRectangle(cornerRadius: 15, style: .continuous)
                        .strokeBorder(
                            isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.05),
                            lineWidth: 0.75
                        )
                )
        )
    }

    // MARK: - Level 3: Clean Node Row (No flags, no ms, no checkboxes)

    private func nodeRow(
        _ node: AnyTLSNode,
        currentGroup: AnyTLSNodeGroup,
        in subSection: VPNModel.GLaDOSSubscriptionGroupSection
    ) -> some View {
        let nodeRules = model.boundRuleNames(for: .node(id: node.id))

        return HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(node.localizedDisplayName)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(Color(.label))
                        .lineLimit(1)

                    if node.trafficMultiplier > 1.0 {
                        Text("\(Int(node.trafficMultiplier))×")
                            .font(.caption2.weight(.bold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1.5)
                            .background(Color.orange.opacity(0.18), in: Capsule())
                            .foregroundStyle(.orange)
                    }
                    if node.isFixedIP {
                        Text("固定IP")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1.5)
                            .background(DSTheme.emerald.opacity(0.18), in: Capsule())
                            .foregroundStyle(DSTheme.emerald)
                    }
                }

                if !nodeRules.isEmpty {
                    Text("分流：\(nodeRules.joined(separator: " / "))")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(DSTheme.emerald)
                        .lineLimit(1)
                }
            }

            Spacer(minLength: 8)

            Menu {
                Section("移动至「\(subSection.title)」其他分组") {
                    ForEach(subSection.groups) { target in
                        if target.group.id != currentGroup.id {
                            Button(target.group.name) {
                                model.moveGLaDOSNode(id: node.id, toGroupID: target.group.id)
                            }
                        }
                    }
                    if !currentGroup.isPendingGroup {
                        Button("待定分组") {
                            model.moveGLaDOSNode(id: node.id, toGroupID: AnyTLSNode.scopedPendingGroupID(scopeID: subSection.scopeID))
                        }
                    }
                    Button("恢复按国家自动识别") {
                        model.moveGLaDOSNode(id: node.id, toGroupID: nil)
                    }
                }

                Button {
                    bindingContext = RuleBindingSheetContext(
                        target: .node(id: node.id),
                        title: node.localizedDisplayName
                    )
                } label: {
                    Label("关联分流规则", systemImage: "link")
                }

                Divider()

                Button("删除节点", role: .destructive) {
                    pendingDeleteNode = node
                }
            } label: {
                Image(systemName: "folder.badge.gearshape")
                    .font(.subheadline)
                    .foregroundStyle(Color(.secondaryLabel))
                    .padding(6)
                    .contentShape(Rectangle())
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    // MARK: - Group & Region Badges

    private func groupBadge(for group: AnyTLSNodeGroup) -> some View {
        let (label, tint): (String?, Color) = {
            if !group.isSystem {
                return (nil, .purple)
            }
            if let code = group.regionCode?.uppercased(), !code.isEmpty {
                let normalized = code == "UK" ? "GB" : code
                return (normalized, regionColor(for: normalized))
            }
            return (nil, Color(.systemGray))
        }()

        return ZStack {
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(tint.opacity(isDark ? 0.24 : 0.14))
                .overlay(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .strokeBorder(tint.opacity(isDark ? 0.42 : 0.22), lineWidth: 0.75)
                )
                .frame(width: 32, height: 32)

            if let label {
                Text(label)
                    .font(.system(size: 11, weight: .bold, design: .rounded))
                    .foregroundStyle(isDark ? tint.opacity(0.95) : tint)
            } else {
                Image(systemName: group.isPendingGroup ? "tray.fill" : "folder.fill")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(isDark ? tint.opacity(0.95) : tint)
            }
        }
    }

    private func regionColor(for code: String) -> Color {
        switch code {
        case "JP": return DSTheme.sapphire
        case "SG": return .teal
        case "HK": return .cyan
        case "US": return .indigo
        case "TW": return DSTheme.emerald
        case "KR": return .blue
        default: return .purple
        }
    }
}

// MARK: - Batch Add Nodes Sheet (Option 1)

private struct BatchAddNodesSheet: View {
    var model: VPNModel
    let subscriptionScopeID: String
    let subscriptionTitle: String
    let targetGroup: AnyTLSNodeGroup

    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var selectedNodeIDs: Set<String> = []

    private var isDark: Bool { colorScheme == .dark }

    private struct CandidateNode: Identifiable {
        let node: AnyTLSNode
        let currentGroupName: String
        var id: String { node.id }
    }

    private var candidateNodes: [CandidateNode] {
        guard let sub = model.gladosSubscriptionSections.first(where: { $0.scopeID == subscriptionScopeID }) else {
            return []
        }
        var result: [CandidateNode] = []
        for grpSec in sub.groups where grpSec.group.id != targetGroup.id {
            for node in grpSec.nodes {
                result.append(CandidateNode(node: node, currentGroupName: grpSec.group.name))
            }
        }
        return result
    }

    var body: some View {
        NavigationStack {
            ZStack {
                SettingsBentoBackground()

                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        // Target Group Banner
                        HStack(spacing: 12) {
                            SettingsGlassBadge(systemName: "folder.fill", tint: .purple)
                            VStack(alignment: .leading, spacing: 3) {
                                Text("目标分组：\(targetGroup.name) · 所属订阅：\(subscriptionTitle)")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(Color(.label))
                                    .lineLimit(2)
                                Text("勾选节点将从原分组迁入此分组（单节点仅归属一个分组）")
                                    .font(.caption2)
                                    .foregroundStyle(Color(.secondaryLabel))
                            }
                            Spacer(minLength: 4)
                        }
                        .padding(14)
                        .background(SettingsBentoCardSurface())

                        if candidateNodes.isEmpty {
                            Text("该订阅下暂无其他可迁入的节点。")
                                .font(.caption)
                                .foregroundStyle(Color(.secondaryLabel))
                                .frame(maxWidth: .infinity)
                                .padding(20)
                                .background(SettingsBentoCardSurface())
                        } else {
                            VStack(spacing: 0) {
                                ForEach(Array(candidateNodes.enumerated()), id: \.element.id) { idx, item in
                                    if idx > 0 {
                                        SettingsHairlineDivider(leading: 58)
                                    }
                                    candidateRow(item)
                                }
                            }
                            .background(SettingsBentoCardSurface())
                        }
                    }
                    .padding(16)
                }
                .scrollIndicators(.hidden)
            }
            .navigationTitle("添加节点")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(selectedNodeIDs.isEmpty ? "确认移入" : "确认移入 (\(selectedNodeIDs.count))") {
                        model.moveGLaDOSNodes(ids: Array(selectedNodeIDs), toGroupID: targetGroup.id)
                        dismiss()
                    }
                    .fontWeight(.semibold)
                    .disabled(selectedNodeIDs.isEmpty)
                }
            }
        }
    }

    private func candidateRow(_ item: CandidateNode) -> some View {
        let isSelected = selectedNodeIDs.contains(item.id)
        let code = item.node.regionBadgeCode
        let tint: Color = {
            switch code {
            case "JP": return DSTheme.sapphire
            case "SG": return .teal
            case "HK": return .cyan
            case "US": return .indigo
            case "TW": return DSTheme.emerald
            default: return .purple
            }
        }()

        return Button {
            if isSelected {
                selectedNodeIDs.remove(item.id)
            } else {
                selectedNodeIDs.insert(item.id)
            }
        } label: {
            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(tint.opacity(isDark ? 0.24 : 0.14))
                        .frame(width: 30, height: 30)
                    Text(code)
                        .font(.system(size: 11, weight: .bold, design: .rounded))
                        .foregroundStyle(isDark ? tint.opacity(0.95) : tint)
                }

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(item.node.localizedDisplayName)
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(Color(.label))
                            .lineLimit(1)

                        if item.node.trafficMultiplier > 1.0 {
                            Text("\(Int(item.node.trafficMultiplier))×")
                                .font(.caption2.weight(.bold))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Color.orange.opacity(0.18), in: Capsule())
                                .foregroundStyle(.orange)
                        }
                        if item.node.isFixedIP {
                            Text("固定IP")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(DSTheme.emerald.opacity(0.18), in: Capsule())
                                .foregroundStyle(DSTheme.emerald)
                        }
                    }

                    Text("当前分组：\(item.currentGroupName)")
                        .font(.caption2)
                        .foregroundStyle(Color(.secondaryLabel))
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.title3)
                    .foregroundStyle(isSelected ? DSTheme.sapphire : Color(.secondaryLabel))
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 11)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

// MARK: - 1-to-1 Rule Binding Sheet

private struct AnyTLSRuleBindingSheet: View {
    var model: VPNModel
    let target: AnyTLSRuleTarget
    let targetTitle: String

    @Environment(\.dismiss) private var dismiss
    @State private var selectedRuleIDs: Set<String> = []

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("目标：\(targetTitle)")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(DSTheme.sapphire)
                        Text("勾选规则即可关联至当前目标；若规则已关联其他分组或节点，勾选后将自动更新为当前目标。")
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(14)
                    .background(SettingsBentoCardSurface())

                    VStack(spacing: 0) {
                        ForEach(Array(model.splitRuleConfig.subscriptions.enumerated()), id: \.element.id) { idx, sub in
                            if idx > 0 { Divider().padding(.leading, 16) }
                            ruleRow(sub)
                        }
                    }
                    .background(SettingsBentoCardSurface())
                }
                .padding(16)
            }
            .background(SettingsBentoBackground())
            .navigationTitle("关联分流规则")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("确认更新") {
                        model.updateRuleBindings(for: target, selectedRuleIDs: selectedRuleIDs)
                        dismiss()
                    }
                    .fontWeight(.semibold)
                }
            }
            .onAppear {
                selectedRuleIDs = Set(model.boundRuleIDs(for: target))
            }
        }
    }

    private func ruleRow(_ sub: RuleSubscription) -> some View {
        let isSelected = selectedRuleIDs.contains(sub.id)
        let currentOwnerLabel = model.ruleBindingDisplayLabel(forRuleID: sub.id)
        let boundElsewhere = !isSelected && currentOwnerLabel != nil && model.gladosRuleBindings[sub.id] != target

        return Button {
            if isSelected {
                selectedRuleIDs.remove(sub.id)
            } else {
                selectedRuleIDs.insert(sub.id)
            }
        } label: {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(sub.name)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color(.label))

                    if isSelected {
                        Text("已关联：\(targetTitle)")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(DSTheme.sapphire)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(DSTheme.sapphire.opacity(0.16)))
                    } else if let owner = currentOwnerLabel, boundElsewhere {
                        Text("当前关联：\(owner)（勾选将更新至此）")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(.purple)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(Color.purple.opacity(0.15)))
                    } else {
                        Text("当前关联：跟随主线路")
                            .font(.caption2)
                            .foregroundStyle(Color(.secondaryLabel))
                    }
                }

                Spacer(minLength: 8)

                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.title3)
                    .foregroundStyle(isSelected ? DSTheme.sapphire : Color(.secondaryLabel))
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

import SwiftUI

struct GLaDOSSubscriptionsView: View {
    var model: VPNModel
    @State private var showImportSheet = false
    @State private var importMode: ImportMode = .subscriptionURL
    @State private var urlInput = ""
    @State private var contentInput = ""
    @State private var nameInput = ""
    @State private var expandedGroupIDs: Set<String> = []
    @State private var showNewGroupAlert = false
    @State private var newGroupName = ""
    @State private var renamingGroup: AnyTLSNodeGroup?
    @State private var renameGroupText = ""
    @State private var pendingDeleteGroup: AnyTLSNodeGroup?
    @State private var pendingDeleteSubscription: GLaDOSSubscriptionBundle?
    @State private var pendingDeleteNode: AnyTLSNode?

    private enum ImportMode: String, CaseIterable, Identifiable {
        case subscriptionURL = "订阅链接"
        case rawContent = "订阅文本 / YAML / JSON"
        case singleURI = "单条 anytls:// 节点"
        var id: String { rawValue }
    }

    var body: some View {
        contentWithGroupAlerts
            .alert(
                "确认删除订阅",
                isPresented: Binding(
                    get: { pendingDeleteSubscription != nil },
                    set: { if !$0 { pendingDeleteSubscription = nil } }
                ),
                presenting: pendingDeleteSubscription
            ) { sub in
                Button("取消", role: .cancel) { pendingDeleteSubscription = nil }
                Button("删除", role: .destructive) {
                    model.deleteGLaDOSSubscription(id: sub.id)
                    pendingDeleteSubscription = nil
                }
            } message: { sub in
                Text("确定删除订阅「\(sub.name)」及其包含的 \(sub.nodes.count) 个节点吗？")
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
    }

    private var contentWithGroupAlerts: some View {
        baseContent
            .alert("新建自定义分组", isPresented: $showNewGroupAlert) {
                TextField("例如：流媒体专用 / 日常低倍率", text: $newGroupName)
                Button("取消", role: .cancel) {}
                Button("创建") {
                    model.createGLaDOSCustomGroup(name: newGroupName)
                }
            } message: {
                Text("创建后可将任意节点（含待定分组）移动至该分组，并支持整组自动最快或单选指定。")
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
                Text("删除分组「\(grp.name)」后，组内节点将自动退回原国籍预分组或待定分组。")
            }
    }

    private var baseContent: some View {
        ZStack {
            SettingsBentoBackground()
            mainScrollContent
        }
        .navigationTitle("AnyTLS 节点")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .navigationBarTrailing) {
                Button {
                    Task { await model.measureGLaDOSNodes() }
                } label: {
                    if model.gladosMeasuring {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: "speedometer")
                            .font(.body)
                    }
                }
                .disabled(model.allGLaDOSNodes.isEmpty || model.gladosMeasuring)
                .accessibilityLabel("测速全部节点")

                Button {
                    newGroupName = ""
                    showNewGroupAlert = true
                } label: {
                    Image(systemName: "folder.badge.plus")
                        .font(.body)
                }
                .accessibilityLabel("新建自定义分组")

                Button {
                    showImportSheet = true
                } label: {
                    Image(systemName: "plus")
                        .font(.body.weight(.semibold))
                }
                .accessibilityLabel("导入订阅或节点")
            }
        }
        .onAppear {
            model.reloadGLaDOSState()
            if expandedGroupIDs.isEmpty {
                if case .pinnedNode(let nid) = model.gladosSelectionMode,
                   let match = model.gladosGroups.first(where: { $0.nodes.contains(where: { $0.id == nid }) }) {
                    expandedGroupIDs.insert(match.id)
                } else if let first = model.gladosGroups.first {
                    expandedGroupIDs.insert(first.id)
                }
            }
        }
        .sheet(isPresented: $showImportSheet) {
            importSheet
                .preferredColorScheme(model.settings.theme.colorScheme)
        }
    }

    private var mainScrollContent: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                statusBanners
                subscriptionsSection
                groupsSection
                newCustomGroupButton
            }
            .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
            .padding(.top, SettingsBentoMetrics.topPadding)
            .padding(.bottom, SettingsBentoMetrics.bottomPadding)
        }
        .scrollIndicators(.hidden)
    }

    @ViewBuilder
    private var statusBanners: some View {
        if model.gladosImporting {
            HStack(spacing: 8) {
                ProgressView()
                    .controlSize(.small)
                Text("正在同步 GLaDOS 订阅…")
                    .font(.caption)
                    .foregroundStyle(Color(.secondaryLabel))
            }
            .padding(.horizontal, 6)
        }

        if let err = model.gladosError, !err.isEmpty {
            Text(err)
                .font(.caption)
                .foregroundStyle(.red)
                .padding(.horizontal, 6)
        }
    }

    // MARK: - Subscriptions Section

    private var subscriptionsSection: some View {
        VStack(alignment: .leading, spacing: SettingsBentoMetrics.headerToCardSpacing) {
            HStack {
                Text("已导入订阅 (\(model.gladosSubscriptions.count))")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(Color(.secondaryLabel))
                Spacer()
                if !model.allGLaDOSNodes.isEmpty {
                    Text("共 \(model.allGLaDOSNodes.count) 个节点")
                        .font(.caption)
                        .foregroundStyle(Color(.secondaryLabel))
                }
            }
            .padding(.horizontal, 6)

            if model.gladosSubscriptions.isEmpty {
                VStack(spacing: 10) {
                    Text("尚未导入 AnyTLS 订阅")
                        .font(.subheadline.weight(.medium))
                    Text("点击右上角 + 导入 GLaDOS 订阅链接、YAML/JSON 配置或单条 anytls:// 节点，系统将自动按国籍预分组。")
                        .font(.caption)
                        .foregroundStyle(Color(.secondaryLabel))
                        .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity)
                .padding(18)
                .background(SettingsBentoCardSurface())
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(model.gladosSubscriptions.enumerated()), id: \.element.id) { idx, sub in
                        if idx > 0 { Divider().padding(.leading, SettingsBentoMetrics.rowHorizontalPadding) }
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 12) {
                                SettingsGlassBadge(systemName: "antenna.radiowaves.left.and.right", tint: DSTheme.emerald)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(sub.name)
                                        .font(.body.weight(.medium))
                                    Text("\(sub.format.displayName) · \(sub.nodes.count) 个节点")
                                        .font(.caption)
                                        .foregroundStyle(Color(.secondaryLabel))
                                }
                                Spacer()
                                Button {
                                    Task { await model.refreshGLaDOSSubscription(id: sub.id) }
                                } label: {
                                    Image(systemName: "arrow.clockwise")
                                        .foregroundStyle(DSTheme.sapphire)
                                }
                                .buttonStyle(.plain)
                                .disabled(model.gladosImporting)

                                Button(role: .destructive) {
                                    pendingDeleteSubscription = sub
                                } label: {
                                    Image(systemName: "trash")
                                        .foregroundStyle(.red)
                                }
                                .buttonStyle(.plain)
                            }

                            if let total = sub.totalBytes, let remaining = sub.remainingBytes, total > 0 {
                                let ratio = min(1.0, max(0.0, Double(remaining) / Double(total)))
                                VStack(alignment: .leading, spacing: 4) {
                                    ProgressView(value: ratio)
                                        .tint(DSTheme.sapphire)
                                    HStack {
                                        Text("剩余 \(ByteCountFormatter.string(fromByteCount: remaining, countStyle: .binary)) / \(ByteCountFormatter.string(fromByteCount: total, countStyle: .binary))")
                                            .font(.caption2)
                                            .foregroundStyle(DSTheme.sapphire)
                                        Spacer()
                                        Text("\(Int(ratio * 100))%")
                                            .font(.caption2.monospacedDigit())
                                            .foregroundStyle(Color(.secondaryLabel))
                                    }
                                }
                            }
                        }
                        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                        .padding(.vertical, 12)
                    }
                }
                .background(SettingsBentoCardSurface())
            }
        }
    }

    // MARK: - Groups Section (Dual Selection Mode)

    private var groupsSection: some View {
        VStack(alignment: .leading, spacing: SettingsBentoMetrics.headerToCardSpacing) {
            VStack(alignment: .leading, spacing: 2) {
                Text("节点分组与勾选策略")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(Color(.secondaryLabel))
                Text("勾选分组左侧框：自动应用该组最快线路；点开分组勾选具体节点：固定使用该节点")
                    .font(.caption2)
                    .foregroundStyle(Color(.tertiaryLabel))
            }
            .padding(.horizontal, 6)

            if model.gladosGroups.isEmpty {
                EmptyView()
            } else {
                VStack(spacing: 12) {
                    ForEach(model.gladosGroups) { section in
                        groupCard(section)
                    }
                }
            }
        }
    }

    private func groupCard(_ section: VPNModel.GLaDOSGroupSection) -> some View {
        let group = section.group
        let isExpanded = expandedGroupIDs.contains(group.id)
        let isGroupAutoChecked: Bool = {
            if case .groupAutoFastest(let gid) = model.gladosSelectionMode {
                return gid == group.id
            }
            return false
        }()
        let pinnedNodeInGroup: AnyTLSNode? = {
            if case .pinnedNode(let nid) = model.gladosSelectionMode {
                return section.nodes.first(where: { $0.id == nid })
            }
            return nil
        }()
        let fastest = model.fastestNode(inGroupID: group.id)

        return VStack(spacing: 0) {
            // Group Header
            HStack(spacing: 10) {
                Button {
                    model.selectGLaDOSGroupAutoFastest(group.id)
                } label: {
                    Image(systemName: isGroupAutoChecked ? "checkmark.square.fill" : "square")
                        .font(.title3)
                        .foregroundStyle(isGroupAutoChecked ? DSTheme.sapphire : Color(.secondaryLabel))
                }
                .buttonStyle(.plain)
                .accessibilityLabel("勾选分组 \(group.name) 自动最快")

                Button {
                    withAnimation(.spring(response: 0.25, dampingFraction: 0.86)) {
                        if isExpanded {
                            expandedGroupIDs.remove(group.id)
                        } else {
                            expandedGroupIDs.insert(group.id)
                        }
                    }
                } label: {
                    HStack(spacing: 8) {
                        Text(group.flagEmoji)
                            .font(.title3)

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text("\(group.name) (\(section.nodes.count))")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(Color(.label))
                                    .lineLimit(1)

                                if isGroupAutoChecked {
                                    let msText = fastest?.latencyMs.map { " · \($0) ms" } ?? ""
                                    Text("自动最快\(msText)")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(DSTheme.sapphire)
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background(Capsule().fill(DSTheme.sapphire.opacity(0.18)))
                                } else if pinnedNodeInGroup != nil {
                                    Text("已指定节点")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(DSTheme.emerald)
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background(Capsule().fill(DSTheme.emerald.opacity(0.18)))
                                }
                            }

                            if isGroupAutoChecked, let best = fastest {
                                Text("自动应用最快：\(best.node.localizedDisplayName)")
                                    .font(.caption2)
                                    .foregroundStyle(DSTheme.sapphire)
                                    .lineLimit(1)
                            } else if let pinned = pinnedNodeInGroup {
                                Text("当前指定：\(pinned.localizedDisplayName)")
                                    .font(.caption2)
                                    .foregroundStyle(DSTheme.emerald)
                                    .lineLimit(1)
                            } else if let best = fastest, let ms = best.latencyMs {
                                Text("最快 \(ms) ms · \(best.node.localizedDisplayName)")
                                    .font(.caption2)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                            } else {
                                Text(group.id == AnyTLSNode.pendingGroupID ? "未识别地区的节点，可移动至其他分组" : "展开可单选指定节点")
                                    .font(.caption2)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                            }
                        }

                        Spacer(minLength: 6)

                        if !group.isSystem {
                            Menu {
                                Button("重命名分组") {
                                    renameGroupText = group.name
                                    renamingGroup = group
                                }
                                Button("删除分组", role: .destructive) {
                                    pendingDeleteGroup = group
                                }
                            } label: {
                                Image(systemName: "ellipsis.circle")
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                            }
                        }

                        Image(systemName: isExpanded ? "chevron.up" : "chevron.down")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Color(.secondaryLabel))
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
            .padding(.vertical, 12)

            // Expanded Nodes
            if isExpanded {
                if section.nodes.isEmpty {
                    Divider().padding(.leading, SettingsBentoMetrics.rowHorizontalPadding)
                    Text("该分组暂无节点，可从其他分组移动节点至此。")
                        .font(.caption)
                        .foregroundStyle(Color(.secondaryLabel))
                        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                        .padding(.vertical, 12)
                } else {
                    ForEach(section.nodes) { node in
                        Divider().padding(.leading, SettingsBentoMetrics.rowHorizontalPadding)
                        nodeRow(node, currentGroupID: group.id)
                    }
                }
            }
        }
        .background(SettingsBentoCardSurface())
    }

    private func nodeRow(_ node: AnyTLSNode, currentGroupID: String) -> some View {
        let isPinned: Bool = {
            if case .pinnedNode(let nid) = model.gladosSelectionMode {
                return nid == node.id
            }
            return false
        }()
        let latency = model.gladosLatenciesMs[node.id]

        return HStack(spacing: 10) {
            Button {
                model.selectGLaDOSNode(node)
            } label: {
                Image(systemName: isPinned ? "checkmark.square.fill" : "square")
                    .font(.body)
                    .foregroundStyle(isPinned ? DSTheme.emerald : Color(.secondaryLabel))
            }
            .buttonStyle(.plain)
            .accessibilityLabel("指定节点 \(node.localizedDisplayName)")

            Button {
                model.selectGLaDOSNode(node)
            } label: {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 5) {
                        Text(node.localizedDisplayName)
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(Color(.label))
                            .lineLimit(1)

                        if node.trafficMultiplier > 1.0 {
                            Text("\(Int(node.trafficMultiplier))×")
                                .font(.caption2.weight(.bold))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Color.orange.opacity(0.18), in: Capsule())
                                .foregroundStyle(.orange)
                        }
                        if node.hasAnyTLSTag {
                            Text("AnyTLS")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(DSTheme.sapphire.opacity(0.16), in: Capsule())
                                .foregroundStyle(DSTheme.sapphire)
                        }
                        if node.isFixedIP {
                            Text("固定IP")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(DSTheme.emerald.opacity(0.16), in: Capsule())
                                .foregroundStyle(DSTheme.emerald)
                        }
                    }

                    Text(node.tag)
                        .font(.caption2)
                        .foregroundStyle(Color(.secondaryLabel))
                        .lineLimit(1)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if let latency {
                let text = latency < 0 ? "超时" : "\(latency) ms"
                Text(text)
                    .font(.caption2.weight(.semibold).monospacedDigit())
                    .foregroundStyle(DSTheme.latencyColor(latency))
            }

            Menu {
                Section("移动至分组") {
                    ForEach(model.gladosGroups) { target in
                        if target.group.id != currentGroupID {
                            Button("\(target.group.flagEmoji) \(target.group.name)") {
                                model.moveGLaDOSNode(id: node.id, toGroupID: target.group.id)
                            }
                        }
                    }
                    if currentGroupID != AnyTLSNode.pendingGroupID {
                        Button("📁 待定分组") {
                            model.moveGLaDOSNode(id: node.id, toGroupID: AnyTLSNode.pendingGroupID)
                        }
                    }
                    Button("恢复按名称自动识别") {
                        model.moveGLaDOSNode(id: node.id, toGroupID: nil)
                    }
                }
                Divider()
                Button("删除节点", role: .destructive) {
                    pendingDeleteNode = node
                }
            } label: {
                Text("移至分组")
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(DSTheme.sapphire)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .fill(DSTheme.sapphire.opacity(0.14))
                    )
            }
        }
        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
        .padding(.vertical, 10)
    }

    private var newCustomGroupButton: some View {
        Button {
            newGroupName = ""
            showNewGroupAlert = true
        } label: {
            HStack(spacing: 8) {
                Image(systemName: "plus.circle.fill")
                Text("新建自定义分组")
                    .font(.subheadline.weight(.semibold))
            }
            .foregroundStyle(DSTheme.sapphire)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 13)
            .background(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .strokeBorder(DSTheme.sapphire.opacity(0.45), style: StrokeStyle(lineWidth: 1, dash: [5, 4]))
                    .background(
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .fill(DSTheme.sapphire.opacity(0.08))
                    )
            )
        }
        .buttonStyle(.plain)
    }

    private var importSheet: some View {
        NavigationStack {
            Form {
                Picker("导入方式", selection: $importMode) {
                    ForEach(ImportMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)

                if importMode != .singleURI {
                    TextField("订阅备注名称（可选）", text: $nameInput)
                }

                switch importMode {
                case .subscriptionURL:
                    TextField("https://update.glados-config.com/...", text: $urlInput)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                case .rawContent:
                    TextEditor(text: $contentInput)
                        .frame(minHeight: 160)
                        .font(.caption.monospaced())
                case .singleURI:
                    TextField("anytls://password@host:port?peer=...", text: $urlInput)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
            }
            .navigationTitle("导入 GLaDOS 节点")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showImportSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        switch importMode {
                        case .subscriptionURL:
                            let u = urlInput
                            let n = nameInput
                            showImportSheet = false
                            Task { await model.importGLaDOSSubscription(urlString: u, name: n) }
                        case .rawContent:
                            model.importGLaDOSContent(contentInput, name: nameInput)
                            showImportSheet = false
                        case .singleURI:
                            model.addManualAnyTLSNode(uri: urlInput)
                            showImportSheet = false
                        }
                    }
                }
            }
        }
    }
}

import SwiftUI

struct GLaDOSSubscriptionsView: View {
    var model: VPNModel
    @State private var showImportSheet = false
    @State private var importMode: ImportMode = .subscriptionURL
    @State private var urlInput = ""
    @State private var contentInput = ""
    @State private var nameInput = ""
    @State private var pendingDeleteSubscription: GLaDOSSubscriptionBundle?
    @State private var pendingDeleteNode: AnyTLSNode?

    private enum ImportMode: String, CaseIterable, Identifiable {
        case subscriptionURL = "订阅链接"
        case rawContent = "订阅文本 / YAML / JSON"
        case singleURI = "单条 anytls:// 节点"
        var id: String { rawValue }
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    slotOverviewCard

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

                    subscriptionsSection
                    nodesSection
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle("AnyTLS 节点")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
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
        }
        .sheet(isPresented: $showImportSheet) {
            importSheet
                .preferredColorScheme(model.settings.theme.colorScheme)
        }
        .alert(
            "确认删除订阅",
            isPresented: Binding(
                get: { pendingDeleteSubscription != nil },
                set: { if !$0 { pendingDeleteSubscription = nil } }
            ),
            presenting: pendingDeleteSubscription
        ) { sub in
            Button("取消", role: .cancel) {
                pendingDeleteSubscription = nil
            }
            Button("删除", role: .destructive) {
                model.deleteGLaDOSSubscription(id: sub.id)
                pendingDeleteSubscription = nil
            }
        } message: { sub in
            Text("确定删除订阅「\(sub.name)」及其包含的 \(sub.nodes.count) 个节点吗？已绑定的分流槽位将自动解除。")
        }
        .alert(
            "确认删除节点",
            isPresented: Binding(
                get: { pendingDeleteNode != nil },
                set: { if !$0 { pendingDeleteNode = nil } }
            ),
            presenting: pendingDeleteNode
        ) { node in
            Button("取消", role: .cancel) {
                pendingDeleteNode = nil
            }
            Button("删除", role: .destructive) {
                model.deleteGLaDOSNode(id: node.id)
                pendingDeleteNode = nil
            }
        } message: { node in
            Text("确定删除节点「\(node.tag)」吗？若已绑定到分流槽位将自动解除。")
        }
    }

    private var slotOverviewCard: some View {
        VStack(alignment: .leading, spacing: SettingsBentoMetrics.headerToCardSpacing) {
            Text("5 路分流槽位挂载（槽位 0 为主线路 WARP/AWG）")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(Color(.secondaryLabel))
                .padding(.horizontal, 6)

            VStack(spacing: 0) {
                ForEach(UInt8(1)...UInt8(4), id: \.self) { slot in
                    if slot > 1 {
                        Divider().padding(.leading, SettingsBentoMetrics.rowHorizontalPadding)
                    }
                    HStack(spacing: 12) {
                        SettingsGlassBadge(systemName: "\(slot).circle.fill", tint: DSTheme.sapphire)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("分流槽位 \(slot)")
                                .font(.subheadline.weight(.semibold))
                            Text(model.gladosNode(forSlot: slot)?.tag ?? "未绑定（将按规则兜底策略处理）")
                                .font(.caption)
                                .foregroundStyle(Color(.secondaryLabel))
                                .lineLimit(1)
                        }
                        Spacer()
                        Menu {
                            Button("清除绑定") {
                                model.assignOutboundSlot(slot, nodeID: nil)
                            }
                            ForEach(model.allGLaDOSNodes) { node in
                                Button(node.tag) {
                                    model.assignOutboundSlot(slot, nodeID: node.id)
                                }
                            }
                        } label: {
                            Text(model.gladosNode(forSlot: slot) == nil ? "选择节点" : "更换")
                                .font(.caption.weight(.semibold))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(DSTheme.sapphire.opacity(0.15), in: Capsule())
                        }
                    }
                    .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                    .padding(.vertical, 12)
                }
            }
            .background(SettingsBentoCardSurface())
        }
    }

    private var subscriptionsSection: some View {
        VStack(alignment: .leading, spacing: SettingsBentoMetrics.headerToCardSpacing) {
            Text("已导入订阅 (\(model.gladosSubscriptions.count))")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(Color(.secondaryLabel))
                .padding(.horizontal, 6)

            if model.gladosSubscriptions.isEmpty {
                VStack(spacing: 8) {
                    Text("暂未导入 GLaDOS 订阅")
                        .font(.subheadline.weight(.medium))
                    Text("支持 Sing-box JSON、Mihomo YAML 与 Shadowrocket Base64 三种格式自动识别；首页 Auto 模式仍保持仅在 AWG 与 WG 间切换，不消耗高倍率配额。")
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
                        HStack(spacing: 12) {
                            SettingsGlassBadge(systemName: "antenna.radiowaves.left.and.right", tint: .green)
                            VStack(alignment: .leading, spacing: 3) {
                                Text(sub.name)
                                    .font(.subheadline.weight(.semibold))
                                Text("\(sub.format.displayName) · \(sub.nodes.count) 个节点")
                                    .font(.caption)
                                    .foregroundStyle(Color(.secondaryLabel))
                                if let remaining = sub.remainingBytes, let total = sub.totalBytes, total > 0 {
                                    Text("剩余 \(ByteCountFormatter.string(fromByteCount: remaining, countStyle: .binary)) / \(ByteCountFormatter.string(fromByteCount: total, countStyle: .binary))")
                                        .font(.caption2)
                                        .foregroundStyle(DSTheme.sapphire)
                                }
                            }
                            Spacer()
                            Button {
                                Task { await model.refreshGLaDOSSubscription(id: sub.id) }
                            } label: {
                                Image(systemName: "arrow.clockwise")
                                    .font(.subheadline.weight(.semibold))
                            }
                            .disabled(model.gladosImporting)

                            Button(role: .destructive) {
                                pendingDeleteSubscription = sub
                            } label: {
                                Image(systemName: "trash")
                                    .font(.subheadline)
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

    private var nodesSection: some View {
        VStack(alignment: .leading, spacing: SettingsBentoMetrics.headerToCardSpacing) {
            Text("可用 AnyTLS 节点 (\(model.allGLaDOSNodes.count))")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(Color(.secondaryLabel))
                .padding(.horizontal, 6)

            if !model.allGLaDOSNodes.isEmpty {
                VStack(spacing: 0) {
                    ForEach(Array(model.allGLaDOSNodes.enumerated()), id: \.element.id) { idx, node in
                        if idx > 0 { Divider().padding(.leading, SettingsBentoMetrics.rowHorizontalPadding) }
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack(spacing: 6) {
                                    Text(node.tag)
                                        .font(.subheadline.weight(.medium))
                                        .lineLimit(1)
                                    if node.trafficMultiplier > 1.0 {
                                        Text("\(Int(node.trafficMultiplier))x")
                                            .font(.caption2.weight(.bold))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(Color.orange.opacity(0.18), in: Capsule())
                                            .foregroundStyle(.orange)
                                    }
                                    if node.isFixedIP {
                                        Text("固定IP")
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(DSTheme.sapphire.opacity(0.15), in: Capsule())
                                            .foregroundStyle(DSTheme.sapphire)
                                    }
                                }
                                Text("\(node.server):\(node.port) · \(node.insecure ? "跳过证书校验" : "标准 TLS")")
                                    .font(.caption2)
                                    .foregroundStyle(Color(.secondaryLabel))
                            }
                            Spacer()
                            Menu {
                                ForEach(UInt8(1)...UInt8(4), id: \.self) { slot in
                                    Button("绑定到分流槽位 \(slot)") {
                                        model.assignOutboundSlot(slot, nodeID: node.id)
                                    }
                                }
                                Divider()
                                Button("删除节点", role: .destructive) {
                                    pendingDeleteNode = node
                                }
                            } label: {
                                Image(systemName: "ellipsis.circle")
                                    .font(.title3)
                                    .foregroundStyle(Color(.secondaryLabel))
                            }
                        }
                        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                        .padding(.vertical, 11)
                    }
                }
                .background(SettingsBentoCardSurface())
            }
        }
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

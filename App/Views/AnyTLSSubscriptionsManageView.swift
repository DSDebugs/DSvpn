import SwiftUI

struct AnyTLSSubscriptionsManageView: View {
    var model: VPNModel

    @Environment(\.colorScheme) private var colorScheme
    @State private var showImportSheet = false
    @State private var importMode: ImportMode = .subscriptionURL
    @State private var urlInput = ""
    @State private var contentInput = ""
    @State private var nameInput = ""
    @State private var pendingDeleteSubscription: GLaDOSSubscriptionBundle?

    private var isDark: Bool { colorScheme == .dark }

    private enum ImportMode: String, CaseIterable, Identifiable {
        case subscriptionURL = "订阅链接"
        case rawContent = "订阅文本 / YAML / JSON"
        case singleURI = "单条 anytls:// 节点"
        var id: String { rawValue }
    }

    private func isActiveSubscription(_ sub: GLaDOSSubscriptionBundle) -> Bool {
        let activeID = model.gladosActiveSubscriptionID ?? model.gladosSubscriptions.first?.id
        return sub.id == activeID
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            if model.gladosSubscriptions.isEmpty && model.gladosManualNodes.isEmpty {
                emptyStateView
            } else {
                List {
                    if let err = model.gladosError {
                        Text(err)
                            .font(.caption)
                            .foregroundStyle(.red)
                            .listRowBackground(Color.clear)
                            .listRowSeparator(.hidden)
                    }

                    ForEach(model.gladosSubscriptions) { sub in
                        ZStack {
                            NavigationLink {
                                SubscriptionNodesView(model: model, subscriptionID: sub.id)
                            } label: {
                                EmptyView()
                            }
                            .opacity(0)

                            subscriptionCard(sub, active: isActiveSubscription(sub))
                        }
                        .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 6, trailing: 16))
                        .listRowBackground(Color.clear)
                        .listRowSeparator(.hidden)
                        .swipeActions(edge: .leading, allowsFullSwipe: true) {
                            if !isActiveSubscription(sub) {
                                Button {
                                    model.setActiveGLaDOSSubscription(id: sub.id)
                                } label: {
                                    Label("启用", systemImage: "house.fill")
                                }
                                .tint(DSTheme.sapphire)
                            }
                        }
                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                            Button(role: .destructive) {
                                pendingDeleteSubscription = sub
                            } label: {
                                Label("删除", systemImage: "trash")
                            }

                            if model.gladosStore.subscriptionURL(for: sub.id) != nil {
                                Button {
                                    Task { await model.refreshGLaDOSSubscription(id: sub.id) }
                                } label: {
                                    Label("更新", systemImage: "arrow.clockwise")
                                }
                                .tint(DSTheme.sapphire)
                            }
                        }
                    }

                    if !model.gladosManualNodes.isEmpty {
                        ZStack {
                            NavigationLink {
                                SubscriptionNodesView(model: model, subscriptionID: nil)
                            } label: {
                                EmptyView()
                            }
                            .opacity(0)

                            manualNodesCard
                        }
                        .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 6, trailing: 16))
                        .listRowBackground(Color.clear)
                        .listRowSeparator(.hidden)
                    }

                    Text("右滑启用订阅（仅单个生效）· 左滑更新或删除 · 点击查看节点")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.top, 4)
                        .listRowBackground(Color.clear)
                        .listRowSeparator(.hidden)
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
                .scrollIndicators(.hidden)
            }
        }
        .navigationTitle("订阅管理")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Button {
                    showImportSheet = true
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "plus")
                            .font(.caption.weight(.bold))
                        Text("导入")
                            .font(.subheadline.weight(.semibold))
                    }
                    .foregroundStyle(.primary)
                    .padding(.horizontal, 11)
                    .padding(.vertical, 5)
                    .background(
                        Capsule()
                            .fill(isDark ? Color.white.opacity(0.10) : Color.black.opacity(0.06))
                            .overlay(
                                Capsule()
                                    .strokeBorder(isDark ? Color.white.opacity(0.16) : Color.black.opacity(0.10), lineWidth: 0.75)
                            )
                    )
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("importSubscriptionButton")
            }
        }
        .onAppear { model.reloadGLaDOSState() }
        .sheet(isPresented: $showImportSheet) {
            importSheet
        }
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
    }

    private var emptyStateView: some View {
        VStack(spacing: 14) {
            SettingsGlassBadge(systemName: "dot.radiowaves.left.and.right", tint: DSTheme.sapphire)
            Text("暂无 AnyTLS 订阅")
                .font(.headline.weight(.semibold))
            Text("点击右上角「+ 导入」添加订阅链接、配置文本或单节点 URI")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 32)
            Button {
                showImportSheet = true
            } label: {
                Text("立即导入")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 20)
                    .padding(.vertical, 9)
                    .background(Capsule().fill(DSTheme.sapphire))
            }
            .buttonStyle(.plain)
        }
    }

    private func subscriptionCard(_ sub: GLaDOSSubscriptionBundle, active: Bool) -> some View {
        let tint: Color = active ? DSTheme.sapphire : .orange
        let ratio = usageRatio(sub)
        return VStack(alignment: .leading, spacing: 11) {
            HStack(spacing: 10) {
                SettingsGlassBadge(systemName: "dot.radiowaves.left.and.right", tint: tint)
                Text(sub.name)
                    .font(.body.weight(.semibold))
                    .foregroundStyle(Color(.label))
                    .lineLimit(1)
                Spacer(minLength: 6)
                if active {
                    Text("已启用")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(DSTheme.emerald)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Capsule().fill(DSTheme.emerald.opacity(isDark ? 0.22 : 0.14)))
                } else {
                    Text("未启用")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Capsule().fill(isDark ? Color.white.opacity(0.08) : Color(.tertiarySystemFill)))
                }
                Text("\(sub.nodes.count) 节点")
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Capsule().fill(isDark ? Color.white.opacity(0.08) : Color(.tertiarySystemFill)))
            }

            if let ratio {
                GeometryReader { geo in
                    let w = max(0, geo.size.width)
                    let fill = max(8, w * CGFloat(min(1, max(0, ratio))))
                    ZStack(alignment: .leading) {
                        Capsule()
                            .fill(isDark ? Color.white.opacity(0.10) : Color(.tertiarySystemFill))
                        Capsule()
                            .fill(
                                LinearGradient(
                                    colors: [DSTheme.sapphire, DSTheme.emerald],
                                    startPoint: .leading,
                                    endPoint: .trailing
                                )
                            )
                            .frame(width: fill)
                    }
                }
                .frame(height: 4)
            }

            HStack(spacing: 8) {
                Text(leftMetadataText(sub))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                Spacer(minLength: 6)
                if let expiryText = expiryBadgeText(sub) {
                    HStack(spacing: 4) {
                        Image(systemName: "calendar")
                            .font(.system(size: 10))
                        Text(expiryText)
                            .font(.caption2.weight(.medium))
                            .lineLimit(1)
                    }
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .fill(isDark ? Color.white.opacity(0.08) : Color(.tertiarySystemFill))
                    )
                }
            }
        }
        .padding(14)
        .liquidGlassCard(cornerRadius: 18, isDark: isDark)
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(active ? DSTheme.emerald.opacity(isDark ? 0.50 : 0.35) : Color.clear, lineWidth: 1)
        )
    }

    private var manualNodesCard: some View {
        HStack(spacing: 12) {
            SettingsGlassBadge(systemName: "link", tint: .purple)
            VStack(alignment: .leading, spacing: 2) {
                Text("自建节点")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(Color(.label))
                Text("\(model.gladosManualNodes.count) 个手动节点 · 长期有效")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer()
            Image(systemName: "chevron.right")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Color(.tertiaryLabel))
        }
        .padding(14)
        .liquidGlassCard(cornerRadius: 18, isDark: isDark)
    }

    private func usageRatio(_ sub: GLaDOSSubscriptionBundle) -> Double? {
        guard let used = sub.usedBytes, let total = sub.totalBytes, total > 0 else { return nil }
        return Double(used) / Double(total)
    }

    private func leftMetadataText(_ sub: GLaDOSSubscriptionBundle) -> String {
        let updated = relativeTimeText(sub.updatedAt)
        if let used = sub.usedBytes, let total = sub.totalBytes, total > 0 {
            return "\(VPNModel.formatTraffic(used)) / \(VPNModel.formatTraffic(total)) · \(updated)"
        }
        return "\(sub.nodes.count) 节点 · \(updated)"
    }

    private func relativeTimeText(_ date: Date) -> String {
        let diff = max(0, Int(Date().timeIntervalSince(date)))
        if diff < 60 { return "刚刚更新" }
        if diff < 3600 { return "\(diff / 60)分钟前更新" }
        if diff < 86400 { return "\(diff / 3600)小时前更新" }
        return "\(diff / 86400)天前更新"
    }

    private func expiryBadgeText(_ sub: GLaDOSSubscriptionBundle) -> String? {
        guard let ts = sub.expireTimestamp, ts > 0 else { return nil }
        let expDate = Date(timeIntervalSince1970: ts)
        let days = max(0, Calendar.current.dateComponents([.day], from: Date(), to: expDate).day ?? 0)
        let fmt = DateFormatter()
        fmt.dateFormat = "MM-dd"
        return "剩 \(days) 天 · \(fmt.string(from: expDate))"
    }

    private var importSheet: some View {
        NavigationStack {
            Form {
                Section("导入方式") {
                    Picker("方式", selection: $importMode) {
                        ForEach(ImportMode.allCases) { mode in
                            Text(mode.rawValue).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                }

                if importMode != .singleURI {
                    Section("订阅备注名称") {
                        TextField("例如：我的机场订阅", text: $nameInput)
                    }
                }

                switch importMode {
                case .subscriptionURL:
                    Section("订阅链接") {
                        TextField("https://...", text: $urlInput)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
                    }
                case .rawContent:
                    Section("粘贴 Clash YAML / Base64 / URI 列表") {
                        TextEditor(text: $contentInput)
                            .frame(minHeight: 160)
                            .font(.caption.monospaced())
                    }
                case .singleURI:
                    Section("粘贴 anytls:// 节点链接") {
                        TextField("anytls://password@host:port?sni=...#名称", text: $contentInput)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                }
            }
            .navigationTitle("导入 AnyTLS")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showImportSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        let cleanName = nameInput.trimmingCharacters(in: .whitespacesAndNewlines)
                        switch importMode {
                        case .subscriptionURL:
                            let u = urlInput
                            showImportSheet = false
                            Task { await model.importGLaDOSSubscription(urlString: u, name: cleanName) }
                        case .rawContent:
                            model.importGLaDOSContent(contentInput, name: cleanName)
                            showImportSheet = false
                        case .singleURI:
                            model.addManualAnyTLSNode(uri: contentInput)
                            showImportSheet = false
                        }
                        urlInput = ""
                        contentInput = ""
                        nameInput = ""
                    }
                    .disabled(importMode == .subscriptionURL
                              ? urlInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                              : contentInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}

struct SubscriptionNodesView: View {
    var model: VPNModel
    let subscriptionID: String?

    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }

    private var subscription: GLaDOSSubscriptionBundle? {
        guard let subscriptionID else { return nil }
        return model.gladosSubscriptions.first(where: { $0.id == subscriptionID })
    }

    private var nodes: [AnyTLSNode] {
        if let subscription {
            return subscription.nodes
        }
        return model.gladosManualNodes
    }

    private var pageTitle: String {
        subscription?.name ?? "自建节点"
    }

    private func regionTint(_ code: String) -> Color {
        switch code {
        case "JP": return DSTheme.sapphire
        case "SG": return .teal
        case "HK": return .indigo
        case "US": return .purple
        case "TW": return .orange
        default: return DSTheme.emerald
        }
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    summaryCard

                    HStack(spacing: 6) {
                        Circle()
                            .fill(Color.secondary.opacity(0.6))
                            .frame(width: 6, height: 6)
                        Text("订阅节点 · \(nodes.count) 条")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 4)

                    if nodes.isEmpty {
                        Text("该订阅下暂无节点")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .center)
                            .padding(.vertical, 28)
                            .liquidGlassCard(cornerRadius: 18, isDark: isDark)
                    } else {
                        VStack(spacing: 0) {
                            ForEach(Array(nodes.enumerated()), id: \.element.id) { idx, node in
                                if idx > 0 {
                                    SettingsHairlineDivider()
                                }
                                nodeReadOnlyRow(node)
                            }
                        }
                        .liquidGlassCard(cornerRadius: 18, isDark: isDark)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 12)
                .padding(.bottom, 28)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(pageTitle)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Button {
                    Task { await model.measureGLaDOSNodes(nodes: nodes) }
                } label: {
                    HStack(spacing: 4) {
                        if model.gladosMeasuring {
                            ProgressView().controlSize(.mini)
                        } else {
                            Image(systemName: "speedometer")
                                .font(.caption.weight(.semibold))
                        }
                        Text(model.gladosMeasuring ? "测速中" : "测速")
                            .font(.subheadline.weight(.semibold))
                    }
                    .foregroundStyle(.primary)
                    .padding(.horizontal, 11)
                    .padding(.vertical, 5)
                    .background(
                        Capsule()
                            .fill(isDark ? Color.white.opacity(0.10) : Color.black.opacity(0.06))
                            .overlay(
                                Capsule()
                                    .strokeBorder(isDark ? Color.white.opacity(0.16) : Color.black.opacity(0.10), lineWidth: 0.75)
                            )
                    )
                }
                .buttonStyle(.plain)
                .disabled(nodes.isEmpty || model.gladosMeasuring)
            }
        }
    }

    private var summaryCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let sub = subscription {
                let usedText: String = {
                    if let used = sub.usedBytes, let total = sub.totalBytes, total > 0 {
                        return " · \(VPNModel.formatTraffic(used)) / \(VPNModel.formatTraffic(total))"
                    }
                    return ""
                }()
                let expiryText: String = {
                    guard let ts = sub.expireTimestamp, ts > 0 else { return "" }
                    let days = max(0, Calendar.current.dateComponents([.day], from: Date(), to: Date(timeIntervalSince1970: ts)).day ?? 0)
                    return " · 剩 \(days) 天"
                }()
                Text("\(sub.nodes.count) 个节点\(usedText)\(expiryText)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)

                if let used = sub.usedBytes, let total = sub.totalBytes, total > 0 {
                    let ratio = min(1.0, max(0.0, Double(used) / Double(total)))
                    GeometryReader { geo in
                        let w = max(0, geo.size.width)
                        ZStack(alignment: .leading) {
                            Capsule()
                                .fill(isDark ? Color.white.opacity(0.10) : Color(.tertiarySystemFill))
                            Capsule()
                                .fill(LinearGradient(colors: [DSTheme.sapphire, DSTheme.emerald], startPoint: .leading, endPoint: .trailing))
                                .frame(width: max(8, w * CGFloat(ratio)))
                        }
                    }
                    .frame(height: 4)
                }
            } else {
                Text("\(nodes.count) 个手动节点 · 长期有效")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .liquidGlassCard(cornerRadius: 16, isDark: isDark)
    }

    private func nodeReadOnlyRow(_ node: AnyTLSNode) -> some View {
        let code = node.regionBadgeCode
        let tint = regionTint(code)
        let grpName = model.groupName(for: node)
        let rules = model.effectiveSplitRuleNames(for: node)
        let ms = model.gladosLatenciesMs[node.id]

        return HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(tint.opacity(isDark ? 0.22 : 0.14))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(tint.opacity(isDark ? 0.42 : 0.24), lineWidth: 0.75)
                    )
                    .frame(width: 30, height: 30)
                Text(code)
                    .font(.system(size: 11, weight: .bold, design: .rounded))
                    .foregroundStyle(isDark ? tint.opacity(0.95) : tint)
            }

            VStack(alignment: .leading, spacing: 5) {
                Text(node.localizedDisplayName)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color(.label))
                    .lineLimit(1)

                HStack(spacing: 6) {
                    Text(grpName)
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2.5)
                        .background(Capsule().fill(isDark ? Color.white.opacity(0.08) : Color(.tertiarySystemFill)))
                        .lineLimit(1)

                    ForEach(rules, id: \.self) { ruleName in
                        Text(ruleName)
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.purple)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2.5)
                            .background(Capsule().fill(Color.purple.opacity(isDark ? 0.22 : 0.12)))
                            .lineLimit(1)
                    }
                }
            }

            Spacer(minLength: 8)

            latencyPill(ms)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
    }

    @ViewBuilder
    private func latencyPill(_ ms: Int?) -> some View {
        if let ms, ms > 0 {
            let pillTint: Color = ms < 120 ? DSTheme.emerald : .orange
            Text("\(ms) ms")
                .font(.caption.weight(.semibold).monospacedDigit())
                .foregroundStyle(pillTint)
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(
                    Capsule()
                        .fill(pillTint.opacity(isDark ? 0.18 : 0.12))
                        .overlay(
                            Capsule()
                                .strokeBorder(pillTint.opacity(isDark ? 0.36 : 0.20), lineWidth: 0.75)
                        )
                )
        } else {
            Text(model.gladosMeasuring ? "测速中" : "未测速")
                .font(.caption2.weight(.medium))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(Capsule().fill(isDark ? Color.white.opacity(0.07) : Color(.tertiarySystemFill)))
        }
    }
}

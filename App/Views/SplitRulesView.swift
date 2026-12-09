import SwiftUI

struct SplitRulesView: View {
    var model: VPNModel
    @Environment(\.colorScheme) private var colorScheme
    @State private var editingSubscription: RuleSubscription?
    @State private var showingAddSheet = false
    @State private var statusBanner: String?

    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(spacing: SettingsBentoMetrics.sectionSpacing) {
                    heroSummaryCard
                    rulesListSection
                    importBottomButton
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(t("分流规则"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .navigationBarTrailing) {
                NavigationLink {
                    SplitRuleLogView(model: model)
                } label: {
                    Image(systemName: "doc.text.magnifyingglass")
                        .font(.subheadline.weight(.semibold))
                }
                .accessibilityLabel(t("分流日志"))

                Button {
                    showingAddSheet = true
                } label: {
                    Image(systemName: "plus")
                        .font(.body.weight(.semibold))
                }
                .accessibilityLabel(t("添加规则订阅"))
            }
        }
        .sheet(isPresented: $showingAddSheet) {
            RuleSubscriptionEditorSheet(
                model: model,
                existing: nil,
                canMoveUp: false,
                canMoveDown: false
            )
        }
        .sheet(item: $editingSubscription) { sub in
            let idx = model.splitRuleConfig.subscriptions.firstIndex(where: { $0.id == sub.id })
            RuleSubscriptionEditorSheet(
                model: model,
                existing: sub,
                canMoveUp: (idx ?? 0) > 0,
                canMoveDown: idx.map { $0 + 1 < model.splitRuleConfig.subscriptions.count } ?? false
            )
        }
    }

    // MARK: - Top Hero Summary & FINAL Policy Card

    private var heroSummaryCard: some View {
        VStack(spacing: 14) {
            HStack(spacing: 12) {
                ZStack {
                    Circle()
                        .fill(DSTheme.sapphire.opacity(isDark ? 0.22 : 0.12))
                        .frame(width: 44, height: 44)
                    Image(systemName: "arrow.triangle.branch")
                        .font(.system(size: 19, weight: .semibold))
                        .foregroundStyle(DSTheme.sapphire)
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text(t(LocalizedText(model.splitStatusText)))
                        .font(.headline)
                        .foregroundStyle(.primary)
                    Text("已启用 \(model.splitRuleConfig.enabledGroupCount) 组 · \(formatRuleCount(model.splitRuleConfig.enabledRuleCount)) 条规则")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }

                Spacer(minLength: 8)

                Button {
                    Task {
                        let summary = await model.refreshAllSplitRules(onlyDue: false)
                        statusBanner = summary
                    }
                } label: {
                    HStack(spacing: 5) {
                        if model.updatingSplitRules {
                            ProgressView().controlSize(.mini)
                        }
                        Text(t(model.updatingSplitRules ? "更新中" : "全部更新"))
                            .font(.caption.weight(.semibold))
                    }
                    .foregroundStyle(DSTheme.sapphire)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(Capsule().fill(DSTheme.sapphire.opacity(isDark ? 0.22 : 0.12)))
                }
                .buttonStyle(.plain)
                .disabled(model.updatingSplitRules)
            }

            if model.settings.routing.mode == .global {
                Label(t("当前为全局模式，以下分流规则暂不生效"), systemImage: "info.circle.fill")
                    .font(.caption)
                    .foregroundStyle(DSTheme.sapphire)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            if model.needsInitialSplitRuleSync && !model.updatingSplitRules {
                Label(t("分流规则尚未下载，外网暂将直连"), systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            if let issue = model.splitRuleIssue {
                Label(issue, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            if let banner = statusBanner, !banner.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(DSTheme.emerald)
                    Text(banner)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                    Spacer()
                    Button {
                        statusBanner = nil
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(DSTheme.emerald.opacity(isDark ? 0.16 : 0.08))
                )
            }

            Divider()

            VStack(spacing: 10) {
                HStack {
                    Text(t("未命中兜底"))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Spacer()
                    Text("FINAL")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(Color(.systemGray5)))
                }

                HStack(spacing: 4) {
                    ForEach(RuleAction.allCases) { action in
                        let selected = model.splitRuleConfig.finalAction == action
                        Button {
                            withAnimation(.snappy(duration: 0.2)) {
                                model.setFinalSplitAction(action)
                            }
                        } label: {
                            Text(t(LocalizedText(action.label)))
                                .font(.subheadline.weight(selected ? .semibold : .medium))
                                .foregroundStyle(selected ? .white : .primary)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 8)
                                .background(
                                    Capsule()
                                        .fill(selected ? actionColor(action) : Color.clear)
                                )
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(3)
                .background(
                    Capsule().fill(isDark ? Color.white.opacity(0.08) : Color(.systemGray6))
                )
            }
        }
        .padding(16)
        .background(cardSurface)
    }

    // MARK: - Rule List Section

    private var rulesListSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(t("规则列表"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text(t("按顺序匹配"))
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
            .padding(.horizontal, 4)

            VStack(spacing: 10) {
                ForEach(model.splitRuleConfig.subscriptions) { sub in
                    ruleRowCard(sub)
                }
            }
        }
    }

    private func ruleRowCard(_ sub: RuleSubscription) -> some View {
        HStack(spacing: 12) {
            Button {
                editingSubscription = sub
            } label: {
                HStack(spacing: 12) {
                    ZStack {
                        Circle()
                            .fill(actionColor(sub.action).opacity(isDark ? 0.22 : 0.12))
                            .frame(width: 40, height: 40)
                        Image(systemName: iconForSubscription(sub))
                            .font(.system(size: 17, weight: .semibold))
                            .foregroundStyle(actionColor(sub.action))
                    }

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(sub.name)
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            Text(t(LocalizedText(sub.action.label)))
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(actionColor(sub.action))
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(
                                    Capsule().fill(actionColor(sub.action).opacity(isDark ? 0.22 : 0.12))
                                )
                        }

                        if let err = sub.lastError, !err.isEmpty {
                            Text(err)
                                .font(.caption)
                                .foregroundStyle(.orange)
                                .lineLimit(1)
                        } else {
                            Text(sub.summarySubtitle)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }

                    Spacer(minLength: 4)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Toggle("", isOn: Binding(
                get: { sub.enabled },
                set: { enabled in
                    model.toggleSplitRule(id: sub.id, enabled: enabled)
                }
            ))
            .labelsHidden()
            .tint(DSTheme.emerald)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(cardSurface)
    }

    // MARK: - Bottom Import Button

    private var importBottomButton: some View {
        Button {
            showingAddSheet = true
        } label: {
            HStack(spacing: 6) {
                Image(systemName: "plus")
                    .font(.subheadline.weight(.semibold))
                Text(t("导入 URL 规则订阅"))
                    .font(.subheadline.weight(.semibold))
            }
            .foregroundStyle(DSTheme.sapphire)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 14)
            .background(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .fill(DSTheme.sapphire.opacity(isDark ? 0.20 : 0.11))
            )
        }
        .buttonStyle(.plain)
        .padding(.top, 4)
    }

    // MARK: - Helpers

    private var cardSurface: some View {
        SettingsBentoCardSurface()
    }

    private func actionColor(_ action: RuleAction) -> Color {
        switch action {
        case .proxy: return DSTheme.sapphire
        case .direct: return DSTheme.emerald
        case .reject: return Color(.systemRed)
        }
    }

    private func iconForSubscription(_ sub: RuleSubscription) -> String {
        if sub.isBuiltIn { return "globe.asia.australia.fill" }
        switch sub.action {
        case .reject: return "shield.slash.fill"
        case .direct: return "network"
        case .proxy: return "globe"
        }
    }

    private func formatRuleCount(_ count: Int) -> String {
        let f = NumberFormatter()
        f.numberStyle = .decimal
        return f.string(from: NSNumber(value: count)) ?? "\(count)"
    }
}

// MARK: - Add / Edit Subscription Sheet

private struct RuleSubscriptionEditorSheet: View {
    var model: VPNModel
    let existing: RuleSubscription?
    let canMoveUp: Bool
    let canMoveDown: Bool

    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var url: String
    @State private var action: RuleAction
    @State private var updateInterval: RuleUpdateInterval
    @State private var customHoursText: String
    @State private var saving = false
    @State private var errorMessage: String?

    init(model: VPNModel, existing: RuleSubscription?, canMoveUp: Bool, canMoveDown: Bool) {
        self.model = model
        self.existing = existing
        self.canMoveUp = canMoveUp
        self.canMoveDown = canMoveDown
        _name = State(initialValue: existing?.name ?? "")
        _url = State(initialValue: existing?.url ?? "")
        _action = State(initialValue: existing?.action ?? .reject)
        _updateInterval = State(initialValue: existing?.updateInterval ?? .daily)
        _customHoursText = State(initialValue: String(existing?.customIntervalHours ?? 24))
    }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    HStack {
                        Text(t("名称"))
                            .frame(width: 72, alignment: .leading)
                        TextField(t("例如：广告拦截规则"), text: $name)
                    }
                    HStack(alignment: .top) {
                        Text(t("规则链接"))
                            .frame(width: 72, alignment: .leading)
                            .padding(.top, 2)
                        TextField("https://...", text: $url, axis: .vertical)
                            .font(.system(.footnote, design: .monospaced))
                            .lineLimit(2...5)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .keyboardType(.URL)
                    }
                } header: {
                    Text(t("规则信息"))
                }

                Section {
                    HStack(spacing: 4) {
                        ForEach(RuleAction.allCases) { item in
                            let selected = action == item
                            Button {
                                action = item
                            } label: {
                                Text(t(LocalizedText(item.label)))
                                    .font(.subheadline.weight(selected ? .semibold : .medium))
                                    .foregroundStyle(selected ? .white : .primary)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 8)
                                    .background(
                                        Capsule().fill(selected ? colorFor(item) : Color.clear)
                                    )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(3)
                    .background(Capsule().fill(Color(.systemGray6)))
                    .listRowInsets(EdgeInsets(top: 10, leading: 12, bottom: 10, trailing: 12))
                } header: {
                    Text(t("分流策略"))
                } footer: {
                    Text(t("IP 规则支持代理/直连/拒绝（按列表顺序优先生效）；域名规则在原生 L3 模式下仅支持 DNS 拦截（拒绝）。"))
                }

                Section {
                    NavigationLink {
                        SettingsSelectionList(
                            title: t("更新频率"),
                            choices: RuleUpdateInterval.allCases,
                            selection: $updateInterval
                        ) { t(LocalizedText($0.label)) }
                    } label: {
                        HStack {
                            Text(t("更新频率"))
                            Spacer()
                            Text(t(LocalizedText(updateInterval.label)))
                                .foregroundStyle(.secondary)
                        }
                    }

                    if updateInterval == .custom {
                        HStack {
                            Text(t("自定义间隔"))
                            Spacer()
                            TextField("24", text: $customHoursText)
                                .keyboardType(.numberPad)
                                .multilineTextAlignment(.trailing)
                                .frame(width: 72)
                            Text(t("小时"))
                                .foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    Text(t("自动更新"))
                } footer: {
                    Text(t("支持 12 小时 / 每天 / 每 3 天 / 每周 / 仅手动 / 自定义小时。"))
                }

                if let existing {
                    if canMoveUp || canMoveDown {
                        Section {
                            if canMoveUp {
                                Button {
                                    model.moveSplitRule(id: existing.id, offset: -1)
                                    dismiss()
                                } label: {
                                    Label(t("上移优先级"), systemImage: "arrow.up")
                                }
                            }
                            if canMoveDown {
                                Button {
                                    model.moveSplitRule(id: existing.id, offset: 1)
                                    dismiss()
                                } label: {
                                    Label(t("下移优先级"), systemImage: "arrow.down")
                                }
                            }
                        } header: {
                            Text(t("匹配顺序"))
                        }
                    }

                    if !existing.isBuiltIn {
                        Section {
                            Button(role: .destructive) {
                                model.deleteSplitRule(id: existing.id)
                                dismiss()
                            } label: {
                                HStack {
                                    Spacer()
                                    Text(t("删除此规则订阅"))
                                    Spacer()
                                }
                            }
                        }
                    }
                }

                Section {
                    Button {
                        Task { await saveAndFetch() }
                    } label: {
                        HStack {
                            Spacer()
                            if saving {
                                ProgressView().tint(.white)
                            } else {
                                Text(t(existing == nil ? "下载并验证规则" : "保存并立即更新"))
                                    .font(.headline)
                                    .foregroundStyle(.white)
                            }
                            Spacer()
                        }
                        .padding(.vertical, 6)
                    }
                    .listRowBackground(DSTheme.sapphire)
                    .disabled(saving || url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .scrollIndicators(.hidden)
            .navigationTitle(t(existing == nil ? "添加规则订阅" : "编辑规则订阅"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(t("取消")) { dismiss() }
                        .disabled(saving)
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button(t("保存")) {
                        Task { await saveOnly() }
                    }
                    .disabled(saving || url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .alert(
                t("规则订阅提示"),
                isPresented: Binding(
                    get: { errorMessage != nil },
                    set: { if !$0 { errorMessage = nil } }
                )
            ) {
                Button(t("好")) { errorMessage = nil }
            } message: {
                Text(errorMessage ?? "")
            }
        }
    }

    private func buildSubscription() -> RuleSubscription {
        let trimmedURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let fallbackName = URL(string: trimmedURL)?.lastPathComponent.nilIfEmpty ?? "自定义规则"
        let hours = max(1, min(720, Int(customHoursText.trimmingCharacters(in: .whitespaces)) ?? 24))
        return RuleSubscription(
            id: existing?.id ?? UUID(),
            name: trimmedName.isEmpty ? fallbackName : trimmedName,
            url: trimmedURL,
            action: action,
            enabled: existing?.enabled ?? true,
            updateInterval: updateInterval,
            customIntervalHours: hours,
            isBuiltIn: existing?.isBuiltIn ?? false,
            lastUpdatedAt: existing?.lastUpdatedAt,
            ipCount: existing?.ipCount ?? 0,
            domainCount: existing?.domainCount ?? 0,
            lastError: nil
        )
    }

    private func saveOnly() async {
        let sub = buildSubscription()
        await model.saveSplitRule(sub, fetchNow: existing == nil)
        dismiss()
    }

    private func saveAndFetch() async {
        saving = true
        defer { saving = false }
        let sub = buildSubscription()
        if let err = await model.saveSplitRule(sub, fetchNow: true) {
            errorMessage = err
        } else {
            dismiss()
        }
    }

    private func colorFor(_ item: RuleAction) -> Color {
        switch item {
        case .proxy: return DSTheme.sapphire
        case .direct: return DSTheme.emerald
        case .reject: return Color(.systemRed)
        }
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}

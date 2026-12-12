import SwiftUI

struct SplitRulesView: View {
    var model: VPNModel
    @Environment(\.colorScheme) private var colorScheme
    private enum ActiveSheet: Identifiable {
        case addSubscription
        case addCustom
        case editSubscription(RuleSubscription)
        case editCustom(RuleSubscription)

        var id: String {
            switch self {
            case .addSubscription: return "add-sub"
            case .addCustom: return "add-custom"
            case .editSubscription(let sub): return "edit-sub-\(sub.id.uuidString)"
            case .editCustom(let sub): return "edit-custom-\(sub.id.uuidString)"
            }
        }
    }

    @State private var activeSheet: ActiveSheet?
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

                Menu {
                    Button {
                        activeSheet = .addCustom
                    } label: {
                        Label(t("添加自定义规则"), systemImage: "slider.horizontal.3")
                    }
                    Button {
                        activeSheet = .addSubscription
                    } label: {
                        Label(t("导入 URL 规则订阅"), systemImage: "link.badge.plus")
                    }
                } label: {
                    Image(systemName: "plus")
                        .font(.body.weight(.semibold))
                }
                .accessibilityLabel(t("添加规则"))
            }
        }
        .sheet(item: $activeSheet) { sheet in
            Group {
                switch sheet {
                case .addSubscription:
                    RuleSubscriptionEditorSheet(model: model, existing: nil, canMoveUp: false, canMoveDown: false)
                case .addCustom:
                    CustomSplitRuleEditorSheet(model: model, existing: nil, canMoveUp: false, canMoveDown: false)
                case .editSubscription(let sub):
                    let idx = model.splitRuleConfig.subscriptions.firstIndex(where: { $0.id == sub.id })
                    RuleSubscriptionEditorSheet(
                        model: model,
                        existing: sub,
                        canMoveUp: (idx ?? 0) > 0,
                        canMoveDown: idx.map { $0 + 1 < model.splitRuleConfig.subscriptions.count } ?? false
                    )
                case .editCustom(let sub):
                    let idx = model.splitRuleConfig.subscriptions.firstIndex(where: { $0.id == sub.id })
                    CustomSplitRuleEditorSheet(
                        model: model,
                        existing: sub,
                        canMoveUp: (idx ?? 0) > 0,
                        canMoveDown: idx.map { $0 + 1 < model.splitRuleConfig.subscriptions.count } ?? false
                    )
                }
            }
            .preferredColorScheme(model.settings.theme.colorScheme)
        }
        .preferredColorScheme(model.settings.theme.colorScheme)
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
                    Text("\(t("已启用")) \(model.splitRuleConfig.enabledGroupCount) \(t("组")) · \(formatRuleCount(model.splitRuleConfig.enabledRuleCount)) \(t("条规则"))")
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
                            .padding(6)
                            .contentShape(Rectangle())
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
        let badgeColor: Color = sub.hasMixedActions ? .indigo : actionColor(sub.effectivePrimaryAction)
        let badgeLabel: String = sub.hasMixedActions ? t("混合") : t(LocalizedText(sub.effectivePrimaryAction.label))
        let idx = model.splitRuleConfig.subscriptions.firstIndex(where: { $0.id == sub.id })
        let canMoveUp = (idx ?? 0) > 0
        let canMoveDown = idx.map { $0 + 1 < model.splitRuleConfig.subscriptions.count } ?? false

        return HStack(spacing: 12) {
            Button {
                if sub.isCustom {
                    activeSheet = .editCustom(sub)
                } else {
                    activeSheet = .editSubscription(sub)
                }
            } label: {
                HStack(spacing: 12) {
                    ZStack {
                        Circle()
                            .fill(badgeColor.opacity(isDark ? 0.22 : 0.12))
                            .frame(width: 40, height: 40)
                        Image(systemName: iconForSubscription(sub))
                            .font(.system(size: 17, weight: .semibold))
                            .foregroundStyle(badgeColor)
                    }

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(sub.name)
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            Text(badgeLabel)
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(badgeColor)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(
                                    Capsule().fill(badgeColor.opacity(isDark ? 0.22 : 0.12))
                                )
                            if sub.isCustom {
                                Text(t("自定义"))
                                    .font(.caption2.weight(.medium))
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(
                                        Capsule().fill(isDark ? Color.white.opacity(0.10) : Color(.systemGray5))
                                    )
                            }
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
        .contextMenu {
            Button {
                if sub.isCustom {
                    activeSheet = .editCustom(sub)
                } else {
                    activeSheet = .editSubscription(sub)
                }
            } label: {
                Label(t("编辑"), systemImage: "square.and.pencil")
            }
            if canMoveUp {
                Button {
                    model.moveSplitRule(id: sub.id, offset: -1)
                } label: {
                    Label(t("上移优先级"), systemImage: "arrow.up")
                }
            }
            if canMoveDown {
                Button {
                    model.moveSplitRule(id: sub.id, offset: 1)
                } label: {
                    Label(t("下移优先级"), systemImage: "arrow.down")
                }
            }
            if !sub.isBuiltIn {
                Button(role: .destructive) {
                    model.deleteSplitRule(id: sub.id)
                } label: {
                    Label(t("删除"), systemImage: "trash")
                }
            }
        }
    }

    // MARK: - Bottom Dual Action Buttons

    private var importBottomButton: some View {
        HStack(spacing: 10) {
            Button {
                activeSheet = .addSubscription
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "plus")
                        .font(.caption.weight(.bold))
                    Text(t("导入 URL 订阅"))
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                }
                .foregroundStyle(DSTheme.sapphire)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 13)
                .background(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .fill(DSTheme.sapphire.opacity(isDark ? 0.18 : 0.10))
                )
            }
            .buttonStyle(.plain)

            Button {
                activeSheet = .addCustom
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "plus")
                        .font(.caption.weight(.bold))
                    Text(t("添加自定义规则"))
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                }
                .foregroundStyle(DSTheme.sapphire)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 13)
                .background(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .fill(DSTheme.sapphire.opacity(isDark ? 0.18 : 0.10))
                )
            }
            .buttonStyle(.plain)
        }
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
        if sub.isCustom { return "slider.horizontal.3" }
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
    @State private var includeApplePushDirect: Bool
    @State private var outboundSlot: UInt8
    @State private var fallbackPolicy: UInt8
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
        _includeApplePushDirect = State(initialValue: existing?.effectiveIncludeApplePushDirect ?? false)
        _outboundSlot = State(initialValue: existing?.outboundSlot ?? 0)
        _fallbackPolicy = State(initialValue: existing?.fallbackPolicy ?? 0)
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

                if action == .proxy {
                    Section {
                        Picker("指定出站线路", selection: $outboundSlot) {
                            Text(model.slotSummaryLabel(for: 0)).tag(UInt8(0))
                            ForEach(UInt8(1)...UInt8(4), id: \.self) { slot in
                                Text(model.slotSummaryLabel(for: slot)).tag(slot)
                            }
                        }
                        if outboundSlot > 0 {
                            Picker("节点缺失兜底", selection: $fallbackPolicy) {
                                Text("自动回退主线路").tag(UInt8(0))
                                Text("严格阻断并告警").tag(UInt8(1))
                            }
                        }
                    } header: {
                        Text("5 路出站指定")
                    }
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

                if existing?.id == RuleSubscription.presetAppleID {
                    Section {
                        Toggle(t("包含推送子域 (push.apple.com)"), isOn: $includeApplePushDirect)
                    } header: {
                        Text(t("Apple 推送补充"))
                    } footer: {
                        Text(t("社区 apple.txt 默认排除 push.apple.com 推送子域（走海外代理）。开启后将把 push.apple.com 一并纳入 Apple 直连。"))
                    }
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
            lastError: nil,
            includeApplePushDirect: existing?.id == RuleSubscription.presetAppleID ? includeApplePushDirect : existing?.includeApplePushDirect,
            outboundSlot: action == .proxy ? outboundSlot : 0,
            fallbackPolicy: fallbackPolicy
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


// MARK: - Add / Edit Custom Split Rule Group Sheet (Per-Row Independent Match Type & Action)

private struct CustomSplitRuleEditorSheet: View {
    private struct EditableRow: Identifiable {
        let id: UUID
        var pattern: String
        var matchType: CustomRuleMatchType
        var action: RuleAction

        init(id: UUID = UUID(), pattern: String = "", matchType: CustomRuleMatchType = .suffix, action: RuleAction = .proxy) {
            self.id = id
            self.pattern = pattern
            self.matchType = matchType
            self.action = action
        }
    }

    var model: VPNModel
    let existing: RuleSubscription?
    let canMoveUp: Bool
    let canMoveDown: Bool

    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var name: String
    @State private var rows: [EditableRow]
    @State private var invalidRowIDs: Set<UUID> = []
    @State private var outboundSlot: UInt8
    @State private var fallbackPolicy: UInt8
    @State private var errorMessage: String?
    @State private var saving = false

    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    init(model: VPNModel, existing: RuleSubscription?, canMoveUp: Bool, canMoveDown: Bool) {
        self.model = model
        self.existing = existing
        self.canMoveUp = canMoveUp
        self.canMoveDown = canMoveDown
        _name = State(initialValue: existing?.name ?? "")
        let initial = (existing?.customEntries ?? []).map {
            EditableRow(id: $0.id, pattern: $0.pattern, matchType: $0.matchType, action: $0.action)
        }
        _rows = State(initialValue: initial.isEmpty ? [EditableRow()] : initial)
        _outboundSlot = State(initialValue: existing?.outboundSlot ?? 0)
        _fallbackPolicy = State(initialValue: existing?.fallbackPolicy ?? 0)
    }

    var body: some View {
        NavigationStack {
            ZStack {
                SettingsBentoBackground()

                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        // Group Name
                        VStack(alignment: .leading, spacing: 8) {
                            Text(t("名称"))
                                .font(.footnote.weight(.medium))
                                .foregroundStyle(.secondary)
                            TextField(t("例如：工作常用"), text: $name)
                                .font(.body)
                                .padding(.horizontal, 14)
                                .padding(.vertical, 12)
                                .background(fieldBackground(invalid: false))
                        }

                        // Per-row rule items
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                Text(t("规则明细"))
                                    .font(.footnote.weight(.medium))
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Text("\(rows.count) \(t("条"))")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }

                            ForEach(rows) { row in
                                ruleItemCard(for: row)
                            }

                            Button {
                                let lastAction = rows.last?.action ?? .proxy
                                withAnimation(.easeInOut(duration: 0.18)) {
                                    rows.append(EditableRow(pattern: "", matchType: .suffix, action: lastAction))
                                }
                            } label: {
                                HStack(spacing: 6) {
                                    Spacer()
                                    Image(systemName: "plus")
                                        .font(.caption.weight(.bold))
                                    Text(t("添加一条规则"))
                                    Spacer()
                                }
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(DSTheme.sapphire)
                                .padding(.vertical, 11)
                                .background(
                                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                                        .fill(DSTheme.sapphire.opacity(isDark ? 0.12 : 0.06))
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                                .strokeBorder(DSTheme.sapphire.opacity(0.35), style: StrokeStyle(lineWidth: 1, dash: [5, 4]))
                                        )
                                )
                            }
                            .buttonStyle(.plain)

                            Text(t("支持域名后缀、精确域名、关键词及 IPv4 / CIDR；粘贴完整网址将自动提取域名。"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        if let errorMessage {
                            Text(errorMessage)
                                .font(.caption)
                                .foregroundStyle(.red)
                        }

                        // Save CTA
                        Button {
                            Task { await saveGroup() }
                        } label: {
                            HStack(spacing: 6) {
                                if saving {
                                    ProgressView().tint(.white).controlSize(.small)
                                }
                                Text(t("保存并生效"))
                                    .font(.subheadline.weight(.semibold))
                            }
                            .foregroundStyle(.white)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 13)
                            .background(
                                RoundedRectangle(cornerRadius: 14, style: .continuous)
                                    .fill(
                                        LinearGradient(
                                            colors: [Color(red: 0.14, green: 0.56, blue: 1.0), DSTheme.sapphire],
                                            startPoint: .top,
                                            endPoint: .bottom
                                        )
                                    )
                                    .shadow(color: DSTheme.sapphire.opacity(0.28), radius: 8, y: 3)
                            )
                        }
                        .buttonStyle(.plain)
                        .disabled(saving)

                        // Ordering & Delete controls for existing group
                        if let existing {
                            HStack(spacing: 10) {
                                if canMoveUp {
                                    Button {
                                        model.moveSplitRule(id: existing.id, offset: -1)
                                        dismiss()
                                    } label: {
                                        Label(t("上移"), systemImage: "arrow.up")
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.primary)
                                            .frame(maxWidth: .infinity)
                                            .padding(.vertical, 10)
                                            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color(.secondarySystemGroupedBackground)))
                                    }
                                    .buttonStyle(.plain)
                                }
                                if canMoveDown {
                                    Button {
                                        model.moveSplitRule(id: existing.id, offset: 1)
                                        dismiss()
                                    } label: {
                                        Label(t("下移"), systemImage: "arrow.down")
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.primary)
                                            .frame(maxWidth: .infinity)
                                            .padding(.vertical, 10)
                                            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color(.secondarySystemGroupedBackground)))
                                    }
                                    .buttonStyle(.plain)
                                }
                                Button(role: .destructive) {
                                    model.deleteSplitRule(id: existing.id)
                                    dismiss()
                                } label: {
                                    Label(t("删除整组"), systemImage: "trash")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.red)
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 10)
                                        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.red.opacity(isDark ? 0.16 : 0.09)))
                                }
                                .buttonStyle(.plain)
                            }
                            .padding(.top, 2)
                        }
                    }
                    .padding(20)
                }
                .scrollIndicators(.hidden)
            }
            .navigationTitle(t(existing == nil ? "添加自定义规则" : "编辑自定义规则"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        dismiss()
                    } label: {
                        Image(systemName: "xmark")
                            .font(.footnote.weight(.bold))
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    private func ruleItemCard(for row: EditableRow) -> some View {
        let isInvalid = invalidRowIDs.contains(row.id)
        return VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 10) {
                TextField(placeholderFor(row.matchType), text: patternBinding(for: row.id))
                    .font(.system(.callout, design: .monospaced))
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .environment(\.layoutDirection, .leftToRight)

                if rows.count > 1 {
                    Button {
                        withAnimation(.easeInOut(duration: 0.18)) {
                            rows.removeAll { $0.id == row.id }
                            invalidRowIDs.remove(row.id)
                        }
                    } label: {
                        Image(systemName: "minus.circle.fill")
                            .font(.title3)
                            .foregroundStyle(.red)
                    }
                    .buttonStyle(.plain)
                }
            }

            HStack(spacing: 8) {
                Menu {
                    ForEach(CustomRuleMatchType.allCases) { mode in
                        Button {
                            setMatchType(mode, for: row.id)
                        } label: {
                            HStack {
                                Text(t(LocalizedText(mode.label)))
                                if row.matchType == mode { Image(systemName: "checkmark") }
                            }
                        }
                    }
                } label: {
                    HStack(spacing: 4) {
                        Text(t(LocalizedText(row.matchType.label)))
                            .font(.caption.weight(.medium))
                        Image(systemName: "chevron.down")
                            .font(.system(size: 9, weight: .bold))
                    }
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(Capsule().fill(isDark ? Color.white.opacity(0.09) : Color(.systemGray6)))
                }

                Menu {
                    ForEach(RuleAction.allCases) { act in
                        Button {
                            setAction(act, for: row.id)
                        } label: {
                            HStack {
                                Text(t(LocalizedText(act.label)))
                                if row.action == act { Image(systemName: "checkmark") }
                            }
                        }
                    }
                } label: {
                    HStack(spacing: 4) {
                        Text(t(LocalizedText(row.action.label)))
                            .font(.caption.weight(.semibold))
                        Image(systemName: "chevron.down")
                            .font(.system(size: 9, weight: .bold))
                    }
                    .foregroundStyle(.white)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(Capsule().fill(actionColor(row.action)))
                }

                Spacer()
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(fieldBackground(invalid: isInvalid))
    }

    private func placeholderFor(_ mode: CustomRuleMatchType) -> String {
        switch mode {
        case .suffix: return "openai.com"
        case .exact: return "nas.home.lan"
        case .keyword: return "google"
        case .ip: return "185.199.108.0/24"
        }
    }

    private func patternBinding(for id: UUID) -> Binding<String> {
        Binding(
            get: { rows.first(where: { $0.id == id })?.pattern ?? "" },
            set: { newValue in
                guard let idx = rows.firstIndex(where: { $0.id == id }) else { return }
                rows[idx].pattern = newValue
                invalidRowIDs.remove(id)
                if rows[idx].matchType != .ip && CustomSplitRuleHelper.detectIPv4(newValue) {
                    rows[idx].matchType = .ip
                }
            }
        )
    }

    private func setMatchType(_ mode: CustomRuleMatchType, for id: UUID) {
        guard let idx = rows.firstIndex(where: { $0.id == id }) else { return }
        rows[idx].matchType = mode
        invalidRowIDs.remove(id)
    }

    private func setAction(_ action: RuleAction, for id: UUID) {
        guard let idx = rows.firstIndex(where: { $0.id == id }) else { return }
        rows[idx].action = action
    }

    private func actionColor(_ action: RuleAction) -> Color {
        switch action {
        case .proxy: return DSTheme.sapphire
        case .direct: return DSTheme.emerald
        case .reject: return Color(.systemRed)
        }
    }

    private func fieldBackground(invalid: Bool) -> some View {
        RoundedRectangle(cornerRadius: 14, style: .continuous)
            .fill(isDark ? Color(white: 0.14) : Color.white)
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(
                        invalid ? Color.red.opacity(0.85) : (isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.06)),
                        lineWidth: invalid ? 1.2 : 0.8
                    )
            )
    }

    private func saveGroup() async {
        invalidRowIDs.removeAll()
        errorMessage = nil

        var validated: [CustomSplitRuleEntry] = []
        var seen = Set<String>()
        var firstError: String?

        for row in rows {
            let raw = row.pattern.trimmingCharacters(in: .whitespacesAndNewlines)
            if raw.isEmpty { continue }
            do {
                let normalized = try CustomSplitRuleHelper.normalizePattern(raw, matchType: row.matchType)
                let dedupKey = "\(row.matchType.rawValue)|\(normalized)"
                if let existingIdx = validated.firstIndex(where: { "\($0.matchType.rawValue)|\($0.pattern)" == dedupKey }) {
                    validated[existingIdx].action = row.action
                } else if !seen.contains(dedupKey) {
                    seen.insert(dedupKey)
                    validated.append(CustomSplitRuleEntry(id: row.id, pattern: normalized, matchType: row.matchType, action: row.action))
                }
            } catch {
                invalidRowIDs.insert(row.id)
                if firstError == nil { firstError = error.localizedDescription }
            }
        }

        if let firstError {
            errorMessage = firstError
            return
        }
        guard !validated.isEmpty else {
            errorMessage = t("请至少填写 1 条有效规则。")
            return
        }

        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedName = trimmedName.isEmpty ? (validated.first?.pattern ?? t("自定义规则")) : trimmedName

        let group = RuleSubscription(
            id: existing?.id ?? UUID(),
            name: resolvedName,
            url: "",
            action: validated[0].action,
            enabled: existing?.enabled ?? true,
            updateInterval: .manual,
            customIntervalHours: 24,
            isBuiltIn: false,
            lastUpdatedAt: Date(),
            ipCount: validated.filter { $0.matchType == .ip }.count,
            domainCount: validated.filter { $0.matchType != .ip }.count,
            lastError: nil,
            isCustom: true,
            customEntries: validated,
            outboundSlot: validated.contains(where: { $0.action == .proxy }) ? outboundSlot : 0,
            fallbackPolicy: fallbackPolicy
        )

        saving = true
        let issue = await model.saveCustomSplitRuleGroup(group)
        saving = false
        if let issue {
            errorMessage = issue
        } else {
            dismiss()
        }
    }
}

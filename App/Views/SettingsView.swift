import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct SettingsView: View {
    var model: VPNModel

    enum CacheDurationOption: Hashable, CaseIterable {
        case days3, days7, days14, days30, never

        var label: String {
            switch self {
            case .days3: return "3 天"
            case .days7: return "7 天"
            case .days14: return "14 天"
            case .days30: return "30 天"
            case .never: return "永不过期"
            }
        }

        static func from(settings: UserSettings) -> Self {
            if settings.cacheNeverExpires { return .never }
            switch settings.cacheDays {
            case ...3: return .days3
            case 4...10: return .days7
            case 11...21: return .days14
            default: return .days30
            }
        }
    }

    @Environment(\.colorScheme) private var colorScheme
    @State private var validationError: String?
    @State private var exportFormat: NodeExportFormat = .clash
    @State private var exportCount = 0
    @State private var exportCopied = false
    @State private var exportCopyResetTask: Task<Void, Never>?
    @State private var exportAvailabilityError: String?

    private var isDark: Bool { colorScheme == .dark }
    private var exportFormats: [NodeExportFormat] { NodeExportFormat.available(for: model.settings.tunnelProtocol) }
    private var activeExportFormat: NodeExportFormat { exportFormats.contains(exportFormat) ? exportFormat : .clash }
    private var exportFamily: IPAddressFamily { model.settings.connectionSettings.addressFamily }
    private var exportKey: String { model.settings.protocolKey + ":" + exportFamily.rawValue }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        ZStack {
            Color(.systemGroupedBackground)
                .ignoresSafeArea()

            RadialGradient(
                colors: [
                    DSTheme.sapphire.opacity(isDark ? 0.14 : 0.07),
                    .clear
                ],
                center: UnitPoint(x: 0.35, y: 0.12),
                startRadius: 20,
                endRadius: 340
            )
            .ignoresSafeArea()
            .allowsHitTesting(false)

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    // Section 1: 通用
                    sectionGroup("通用") {
                        NavigationLink {
                            ThemeSelectionView(model: model, selection: setting(\.theme))
                        } label: {
                            HStack(spacing: 12) {
                                glassBadge(systemName: "sun.max.fill", tint: DSTheme.sapphire)
                                Text(t("主题外观"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 10)
                                Text(t(LocalizedText(model.settings.theme.label)))
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                                chevronIcon
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 13)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("themePicker")

                        hairlineDivider

                        NavigationLink {
                            SplitRulesView(model: model)
                        } label: {
                            HStack(spacing: 12) {
                                glassBadge(systemName: "map.fill", tint: .red)
                                Text(t("分流规则"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 10)
                                Text(
                                    model.settings.routing.mode == .global
                                        ? t("全局模式 · 规则暂停")
                                        : (model.splitRuleConfig.finalAction == .direct
                                            ? "\(model.splitRuleConfig.enabledGroupCount) \(t("组")) · \(t("国内直连"))"
                                            : "\(model.splitRuleConfig.enabledGroupCount) \(t("组")) · \(t(LocalizedText(model.splitRuleConfig.finalAction.label)))")
                                )
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                                chevronIcon
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 13)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("splitRulesRow")

                        hairlineDivider

                        NavigationLink {
                            AdvancedSettingsView(model: model)
                        } label: {
                            HStack(spacing: 12) {
                                glassBadge(systemName: "slider.horizontal.3", tint: DSTheme.sapphire)
                                Text(t("高级选项"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 10)
                                Text(t("账号、网络与重连"))
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                                chevronIcon
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 13)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("advancedSettingsButton")

                        hairlineDivider

                        NavigationLink {
                            GLaDOSSubscriptionsView(model: model)
                        } label: {
                            HStack(spacing: 12) {
                                glassBadge(systemName: "externaldrive.connected.to.line.below.fill", tint: .purple)
                                Text("AnyTLS 节点")
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 10)
                                Text(model.allGLaDOSNodes.isEmpty ? "未导入" : "\(model.allGLaDOSNodes.count) 节点 · \(model.pinnedOutboundSlotCount)/4 槽位")
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                                chevronIcon
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 13)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("gladosSubscriptionsRow")

                    }

                    // Section 1.5: 通知提醒（默认重要事件 + 临时测试按钮）
                    sectionGroup("通知提醒") {
                        HStack(spacing: 12) {
                            glassBadge(systemName: "bell.badge.fill", tint: .orange)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("重要事件弹窗通知")
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Text("默认推送异常断线、节点阻断、线路失效与订阅更新失败")
                                    .font(.caption)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Spacer(minLength: 8)
                            Toggle(
                                "",
                                isOn: Binding(
                                    get: { model.settings.notificationSettings.isEnabled },
                                    set: { newValue in
                                        var updated = model.settings
                                        updated.notificationSettings.isEnabled = newValue
                                        updated.notificationSettings.importantAlertsEnabled = true
                                        try? model.applySettings(updated)
                                        if newValue {
                                            Task {
                                                let granted = await model.enableNotificationsAndRequestPermission()
                                                if !granted {
                                                    var reverted = model.settings
                                                    reverted.notificationSettings.isEnabled = false
                                                    try? model.applySettings(reverted)
                                                }
                                            }
                                        }
                                    }
                                )
                            )
                            .labelsHidden()
                            .tint(DSTheme.emerald)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)
                        .accessibilityIdentifier("importantNotificationToggle")

                        hairlineDivider

                        Button {
                            Task {
                                let ok = await model.sendTestNotification()
                                model.message = ok ? "已发送测试弹窗通知，请留意顶部横幅" : "未获得系统通知权限，请在 iOS 设置中开启"
                            }
                        } label: {
                            HStack(spacing: 12) {
                                glassBadge(systemName: "paperplane.fill", tint: DSTheme.sapphire)
                                Text("发送测试弹窗通知（临时测试）")
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(DSTheme.sapphire)
                                Spacer(minLength: 8)
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 12)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("sendTestNotificationButton")
                    }

                    // Section 2: 优选与连接
                    sectionGroup("优选与连接") {
                        NavigationLink {
                            StrengthSelectionView(model: model, selection: setting(\.strength))
                        } label: {
                            HStack(spacing: 12) {
                                glassBadge(systemName: "gauge.with.dots.needle.67percent", tint: DSTheme.emerald)
                                Text(t("优选强度"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 10)
                                Text(t(LocalizedText(model.settings.strength.label)))
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                                chevronIcon
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 13)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("settingsStrengthPicker")

                        hairlineDivider

                        NavigationLink {
                            CacheDurationSelectionView(model: model, selection: cacheDurationBinding)
                        } label: {
                            HStack(spacing: 12) {
                                glassBadge(systemName: "clock.fill", tint: .orange)
                                Text(t("缓存时长"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 10)
                                Text(t(LocalizedText(SettingsView.CacheDurationOption.from(settings: model.settings).label)))
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                                chevronIcon
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 13)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("cacheDurationPicker")

                        hairlineDivider

                        HStack(spacing: 12) {
                            glassBadge(systemName: "link", tint: DSTheme.emerald)
                            Text(t("自动连接"))
                                .font(.body.weight(.medium))
                                .foregroundStyle(Color(.label))
                            Spacer(minLength: 10)
                            Toggle("", isOn: setting(\.autoConnectAfterOptimization))
                                .labelsHidden()
                                .tint(DSTheme.emerald)
                                .accessibilityIdentifier("autoConnectAfterOptimizationSwitch")
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 11)
                    }

                    // Section 3: 实用工具
                    sectionGroup("实用工具", footer: exportAvailabilityError) {
                        NavigationLink {
                            TrafficStatsSettingsView(model: model)
                        } label: {
                            HStack(spacing: 12) {
                                glassBadge(systemName: "chart.bar.fill", tint: DSTheme.sapphire)
                                Text(t("流量统计"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 10)
                                Text(
                                    model.settings.trafficStatsEnabled
                                        ? "\(t(LocalizedText(model.settings.trafficDisplayPeriod.label))) · \(VPNModel.formatTraffic(model.configuredTrafficSummary.totalBytes))"
                                        : t("已关闭")
                                )
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                                    .monospacedDigit()
                                chevronIcon
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 13)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("trafficStatsSettingsButton")

                        hairlineDivider

                        HStack(spacing: 12) {
                            glassBadge(systemName: "square.and.arrow.up", tint: .indigo)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(t("导出节点"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                if exportFormats.count > 1 {
                                    Menu {
                                        ForEach(exportFormats, id: \.self) { fmt in
                                            Button {
                                                exportFormat = fmt
                                                exportCopied = false
                                            } label: {
                                                if fmt == activeExportFormat {
                                                    Label(fmt.label, systemImage: "checkmark")
                                                } else {
                                                    Text(fmt.label)
                                                }
                                            }
                                        }
                                    } label: {
                                        HStack(spacing: 3) {
                                            Text(activeExportFormat.label)
                                            Image(systemName: "chevron.down")
                                                .font(.system(size: 9, weight: .semibold))
                                        }
                                        .font(.caption)
                                        .foregroundStyle(Color(.secondaryLabel))
                                    }
                                } else {
                                    Text(activeExportFormat.label)
                                        .font(.caption)
                                        .foregroundStyle(Color(.secondaryLabel))
                                }
                            }
                            Spacer()
                            Button {
                                copyNodes()
                            } label: {
                                Text(t(exportCopied ? "已复制" : "复制"))
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(exportCount == 0 ? Color(.secondaryLabel) : (exportCopied ? DSTheme.emerald : DSTheme.sapphire))
                                    .padding(.horizontal, 13)
                                    .padding(.vertical, 6)
                                    .background(
                                        Capsule()
                                            .fill(
                                                exportCount == 0
                                                    ? (isDark ? Color.white.opacity(0.06) : Color(.systemGray5))
                                                    : (exportCopied ? DSTheme.emerald : DSTheme.sapphire).opacity(isDark ? 0.20 : 0.12)
                                            )
                                            .overlay(
                                                Capsule()
                                                    .strokeBorder(
                                                        exportCount == 0
                                                            ? Color.clear
                                                            : (exportCopied ? DSTheme.emerald : DSTheme.sapphire).opacity(isDark ? 0.40 : 0.22),
                                                        lineWidth: 0.75
                                                    )
                                            )
                                    )
                            }
                            .buttonStyle(.plain)
                            .disabled(exportCount == 0)
                            .accessibilityIdentifier("copyNodesButton")
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)

                        hairlineDivider

                        NavigationLink {
                            DiagnosticsView(model: model)
                        } label: {
                            HStack(spacing: 12) {
                                glassBadge(systemName: "waveform.path.ecg", tint: Color(.systemGray))
                                Text(t("连接诊断"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 10)
                                Text(t("日志与排错"))
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                                chevronIcon
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 13)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("diagnosticsButton")
                    }

                    // Section 4: 关于
                    sectionGroup("关于") {
                        HStack(spacing: 12) {
                            glassBadge(systemName: "info.circle.fill", tint: Color(.systemGray))
                            Text(t("版本"))
                                .font(.body.weight(.medium))
                                .foregroundStyle(Color(.label))
                            Spacer()
                            Text(model.shortVersionLabel)
                                .font(.subheadline)
                                .foregroundStyle(Color(.secondaryLabel))
                                .monospacedDigit()
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 13)
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("versionRow")

                        hairlineDivider

                        HStack(spacing: 12) {
                            glassBadge(systemName: "person.fill", tint: .indigo)
                            Text(t("作者"))
                                .font(.body.weight(.medium))
                                .foregroundStyle(Color(.label))
                            Spacer()
                            Text(AppIdentity.author)
                                .font(.subheadline)
                                .foregroundStyle(Color(.secondaryLabel))
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 13)
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("authorRow")
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 10)
                .padding(.bottom, 28)
            }
            .scrollIndicators(.hidden)
        }
        .id(model.settings.language)
        .disabled(model.switching || model.measuring || model.disconnectingForOptimization)
        .navigationTitle(t("设置"))
        .navigationBarTitleDisplayMode(.inline)
        .task(id: exportKey) { exportCopied = false; refreshExportCount() }
        .onChange(of: model.cache) { _, _ in refreshExportCount() }
        .background {
            SettingsBackGesture(edgeOnly: !model.settings.language.isRightToLeft)
                .allowsHitTesting(false).accessibilityHidden(true)
        }
        .alert(
            t("设置提示"),
            isPresented: Binding(
                get: { validationError != nil || model.errorMessage != nil },
                set: { if !$0 { validationError = nil; model.errorMessage = nil } }
            )
        ) {
            Button(t("好")) { validationError = nil; model.errorMessage = nil }
        } message: {
            Text(validationError ?? model.errorMessage ?? "")
        }
        .preferredColorScheme(model.settings.theme.colorScheme)
    }

    // MARK: - Frosted Bento Surface Helpers

    private func sectionGroup<Content: View>(
        _ title: LocalizedText,
        footer: String? = nil,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(t(title))
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 6)

            VStack(spacing: 0) {
                content()
            }
            .background(cardSurface)

            if let footer, !footer.isEmpty {
                Text(footer)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 6)
                    .accessibilityIdentifier("exportStatus")
            }
        }
    }

    private var cardSurface: some View {
        RoundedRectangle(cornerRadius: 20, style: .continuous)
            .fill(isDark ? Color(white: 0.11).opacity(0.94) : Color(.secondarySystemGroupedBackground))
            .overlay(
                RoundedRectangle(cornerRadius: 20, style: .continuous)
                    .strokeBorder(
                        LinearGradient(
                            colors: isDark
                                ? [Color.white.opacity(0.14), Color.white.opacity(0.05)]
                                : [Color.black.opacity(0.06), Color.black.opacity(0.04)],
                            startPoint: .top,
                            endPoint: .bottom
                        ),
                        lineWidth: 1
                    )
            )
            .shadow(color: Color.black.opacity(isDark ? 0.28 : 0.05), radius: 12, y: 4)
    }

    private func glassBadge(systemName: String, tint: Color) -> some View {
        ZStack {
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(tint.opacity(isDark ? 0.22 : 0.14))
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(tint.opacity(isDark ? 0.42 : 0.24), lineWidth: 0.75)
                )
                .frame(width: 28, height: 28)
            Image(systemName: systemName)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(isDark ? tint.opacity(0.95) : tint)
        }
    }

    private var hairlineDivider: some View {
        Rectangle()
            .fill(isDark ? Color.white.opacity(0.07) : Color.black.opacity(0.06))
            .frame(height: 0.5)
            .padding(.leading, 56)
    }

    private var chevronIcon: some View {
        Image(systemName: "chevron.right")
            .font(.caption.weight(.semibold))
            .foregroundStyle(Color(.tertiaryLabel))
    }

    private var cacheDurationBinding: Binding<SettingsView.CacheDurationOption> {
        Binding(
            get: { SettingsView.CacheDurationOption.from(settings: model.settings) },
            set: { option in
                var value = model.settings
                switch option {
                case .days3: value.cacheNeverExpires = false; value.cacheDays = 3
                case .days7: value.cacheNeverExpires = false; value.cacheDays = 7
                case .days14: value.cacheNeverExpires = false; value.cacheDays = 14
                case .days30: value.cacheNeverExpires = false; value.cacheDays = 30
                case .never: value.cacheNeverExpires = true
                }
                guard value != model.settings else { return }
                do { try model.applySettings(value) } catch { validationError = error.localizedDescription }
            }
        )
    }

    private func refreshExportCount() {
        do {
            exportCount = try model.cachedExportCount(kind: model.settings.tunnelProtocol, family: exportFamily)
            exportAvailabilityError = nil
        } catch {
            exportCount = 0
            exportAvailabilityError = error.localizedDescription
        }
    }

    private func copyNodes() {
        do {
            let payload = try model.exportCachedNodes(kind: model.settings.tunnelProtocol, family: exportFamily, format: activeExportFormat)
            UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: payload.text]], options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)])
            exportCopied = true
            exportCopyResetTask?.cancel()
            exportCopyResetTask = Task {
                try? await Task.sleep(for: .seconds(1.5))
                guard !Task.isCancelled else { return }
                exportCopied = false
            }
        } catch {
            validationError = error.localizedDescription
            refreshExportCount()
        }
    }

    private func choiceRow<Value: Hashable>(
        _ title: LocalizedText,
        icon: String,
        tint: Color,
        choices: [Value],
        selection: Binding<Value>,
        label: @escaping (Value) -> String
    ) -> some View {
        NavigationLink {
            SettingsSelectionList(
                title: t(title),
                choices: choices,
                selection: selection,
                label: label
            )
        } label: {
            HStack(spacing: 12) {
                glassBadge(systemName: icon, tint: tint)
                Text(t(title))
                    .font(.body.weight(.medium))
                    .foregroundStyle(Color(.label))
                Spacer(minLength: 10)
                Text(label(selection.wrappedValue))
                    .font(.subheadline)
                    .foregroundStyle(Color(.secondaryLabel))
                    .lineLimit(1)
                chevronIcon
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 13)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func setting<Value>(_ keyPath: WritableKeyPath<UserSettings, Value>) -> Binding<Value> {
        Binding(
            get: { model.settings[keyPath: keyPath] },
            set: { newValue in
                var value = model.settings
                value[keyPath: keyPath] = newValue
                guard value != model.settings else { return }
                do { try model.applySettings(value) } catch { validationError = error.localizedDescription }
            }
        )
    }
}

/// Shared native iOS rounded-square icon badge used across Settings and Advanced Settings.
struct SettingsIconBadge: View {
    let systemName: String
    let color: Color

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .fill(color)
                .frame(width: 28, height: 28)
            Image(systemName: systemName)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(.white)
        }
    }
}

/// Frosted Bento push-in selection list shared across Settings sub-pages.
struct SettingsSelectionList<Value: Hashable>: View {
    let title: String
    let choices: [Value]
    @Binding var selection: Value
    let label: (Value) -> String
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    SettingsBentoSection {
                        ForEach(Array(choices.enumerated()), id: \.element) { index, choice in
                            let isSelected = choice == selection
                            Button {
                                selection = choice
                                dismiss()
                            } label: {
                                HStack(spacing: 12) {
                                    Text(label(choice))
                                        .font(.body.weight(isSelected ? .semibold : .medium))
                                        .foregroundStyle(Color(.label))
                                    Spacer(minLength: 10)
                                    SettingsCheckCircle(selected: isSelected)
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                .background(isSelected ? DSTheme.sapphire.opacity(isDark ? 0.12 : 0.06) : Color.clear)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            if index < choices.count - 1 {
                                SettingsHairlineDivider(leading: 16)
                            }
                        }
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
    }
}

private struct ThemeSelectionView: View {
    var model: VPNModel
    @Binding var selection: UserSettings.Theme
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private func icon(for theme: UserSettings.Theme) -> String {
        switch theme {
        case .system: return "circle.lefthalf.filled"
        case .light: return "sun.max.fill"
        case .dark: return "moon.stars.fill"
        }
    }

    private func tint(for theme: UserSettings.Theme) -> Color {
        switch theme {
        case .system: return DSTheme.sapphire
        case .light: return .orange
        case .dark: return .indigo
        }
    }

    private func subtitle(for theme: UserSettings.Theme) -> LocalizedText {
        switch theme {
        case .system: return "随 iOS 系统设置自动切换"
        case .light: return "明亮通透，适合日间使用"
        case .dark: return "深邃磨砂，护眼省电"
        }
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    SettingsBentoSection(
                        title: t("外观模式"),
                        footer: t("深色模式与主界面磨砂风格完全一致")
                    ) {
                        let all = UserSettings.Theme.allCases
                        ForEach(Array(all.enumerated()), id: \.element.id) { index, theme in
                            let isSelected = selection == theme
                            Button {
                                selection = theme
                                dismiss()
                            } label: {
                                HStack(spacing: 12) {
                                    SettingsGlassBadge(systemName: icon(for: theme), tint: tint(for: theme))
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(t(LocalizedText(theme.label)))
                                            .font(.body.weight(.medium))
                                            .foregroundStyle(Color(.label))
                                        Text(t(subtitle(for: theme)))
                                            .font(.caption)
                                            .foregroundStyle(Color(.secondaryLabel))
                                    }
                                    Spacer(minLength: 10)
                                    SettingsCheckCircle(selected: isSelected)
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                .background(isSelected ? DSTheme.sapphire.opacity(isDark ? 0.12 : 0.06) : Color.clear)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            if index < all.count - 1 {
                                SettingsHairlineDivider()
                            }
                        }
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(t("主题外观"))
        .navigationBarTitleDisplayMode(.inline)
        .preferredColorScheme(model.settings.theme.colorScheme)
    }
}

private struct StrengthSelectionView: View {
    var model: VPNModel
    @Binding var selection: UserSettings.Strength
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private func title(for strength: UserSettings.Strength) -> LocalizedText {
        switch strength {
        case .low: return "低 · 快速扫描"
        case .medium: return "中 · 均衡优选"
        case .high: return "高 · 深度全测"
        }
    }

    private func subtitle(for strength: UserSettings.Strength) -> String {
        "\(strength.candidates) \(t("候选节点")) · \(t("约")) \(strength.budgetSeconds) \(t("秒")) · \(t("保留")) \(strength.cacheSize) \(t("条"))"
    }

    private func tint(for strength: UserSettings.Strength) -> Color {
        switch strength {
        case .low: return .teal
        case .medium: return DSTheme.emerald
        case .high: return .purple
        }
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    SettingsBentoSection(footer: t("强度越高，测速越充分，耗时相应增加")) {
                        let all = UserSettings.Strength.allCases
                        ForEach(Array(all.enumerated()), id: \.element.id) { index, strength in
                            let isSelected = selection == strength
                            Button {
                                selection = strength
                                dismiss()
                            } label: {
                                HStack(spacing: 12) {
                                    SettingsGlassBadge(systemName: "gauge.with.dots.needle.67percent", tint: tint(for: strength))
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Text(t(title(for: strength)))
                                                .font(.body.weight(.medium))
                                                .foregroundStyle(Color(.label))
                                            if strength == .medium {
                                                Text(t("推荐"))
                                                    .font(.caption2.weight(.semibold))
                                                    .foregroundStyle(DSTheme.emerald)
                                                    .padding(.horizontal, 7)
                                                    .padding(.vertical, 2)
                                                    .background(Capsule().fill(DSTheme.emerald.opacity(isDark ? 0.22 : 0.14)))
                                            }
                                        }
                                        Text(subtitle(for: strength))
                                            .font(.caption)
                                            .foregroundStyle(Color(.secondaryLabel))
                                            .monospacedDigit()
                                    }
                                    Spacer(minLength: 10)
                                    SettingsCheckCircle(selected: isSelected)
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                .background(isSelected ? DSTheme.sapphire.opacity(isDark ? 0.12 : 0.06) : Color.clear)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            if index < all.count - 1 {
                                SettingsHairlineDivider()
                            }
                        }
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(t("优选强度"))
        .navigationBarTitleDisplayMode(.inline)
        .preferredColorScheme(model.settings.theme.colorScheme)
    }
}

private struct CacheDurationSelectionView: View {
    var model: VPNModel
    @Binding var selection: SettingsView.CacheDurationOption
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private func subtitle(for option: SettingsView.CacheDurationOption) -> LocalizedText {
        switch option {
        case .days3: return "适合频繁切换网络"
        case .days7: return "兼顾稳定与线路新鲜度"
        case .days14: return "适合长期固定网络"
        case .days30: return "减少重选频率"
        case .never: return "仅在手动重选时更新"
        }
    }


    private func cacheStatusCard(at now: Date) -> some View {
        let ratio = max(0, min(1, model.cacheRemainingRatio(at: now)))
        let statusText = model.cacheExpiryShortText(at: now)
        let nodeCount = model.cache?.results.count ?? 0

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                SettingsGlassBadge(systemName: "clock.fill", tint: .orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text(t("当前缓存状态"))
                        .font(.caption)
                        .foregroundStyle(Color(.secondaryLabel))
                    Text(nodeCount > 0 ? "\(statusText) · \(t("已缓存")) \(nodeCount) \(t("条线路"))" : statusText)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color(.label))
                        .monospacedDigit()
                }
                Spacer()
            }

            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.08))
                    Capsule()
                        .fill(
                            LinearGradient(
                                colors: [.orange, .purple],
                                startPoint: .leading,
                                endPoint: .trailing
                            )
                        )
                        .frame(width: max(ratio > 0 ? 8 : 0, geo.size.width * ratio))
                }
            }
            .frame(height: 5)
        }
        .padding(16)
        .background(SettingsBentoCardSurface())
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    TimelineView(.everyMinute) { context in
                        cacheStatusCard(at: context.date)
                    }

                    SettingsBentoSection(title: t("有效期设置")) {
                        let all = SettingsView.CacheDurationOption.allCases
                        ForEach(Array(all.enumerated()), id: \.element) { index, option in
                            let isSelected = selection == option
                            Button {
                                selection = option
                                dismiss()
                            } label: {
                                HStack(spacing: 12) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Text(t(LocalizedText(option.label)))
                                                .font(.body.weight(.medium))
                                                .foregroundStyle(Color(.label))
                                            if option == .days7 {
                                                Text(t("推荐"))
                                                    .font(.caption2.weight(.semibold))
                                                    .foregroundStyle(DSTheme.emerald)
                                                    .padding(.horizontal, 7)
                                                    .padding(.vertical, 2)
                                                    .background(Capsule().fill(DSTheme.emerald.opacity(isDark ? 0.22 : 0.14)))
                                            }
                                        }
                                        Text(t(subtitle(for: option)))
                                            .font(.caption)
                                            .foregroundStyle(Color(.secondaryLabel))
                                    }
                                    Spacer(minLength: 10)
                                    SettingsCheckCircle(selected: isSelected)
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                .background(isSelected ? DSTheme.sapphire.opacity(isDark ? 0.12 : 0.06) : Color.clear)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            if index < all.count - 1 {
                                SettingsHairlineDivider(leading: 16)
                            }
                        }
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(t("缓存时长"))
        .navigationBarTitleDisplayMode(.inline)
        .preferredColorScheme(model.settings.theme.colorScheme)
    }
}

private struct SettingsBackGesture: UIViewControllerRepresentable {
    let edgeOnly: Bool

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIViewController(context: Context) -> Controller {
        let controller = Controller()
        controller.coordinator = context.coordinator
        controller.edgeOnly = edgeOnly
        return controller
    }

    func updateUIViewController(_ controller: Controller, context: Context) {
        controller.edgeOnly = edgeOnly
        controller.install()
    }

    static func dismantleUIViewController(_ controller: Controller, coordinator: Coordinator) {
        coordinator.restore()
    }

    final class Controller: UIViewController {
        weak var coordinator: Coordinator?
        var edgeOnly = false
        override func viewDidAppear(_ animated: Bool) { super.viewDidAppear(animated); install() }
        func install() {
            guard let navigation = navigationController else { return }
            coordinator?.install(on: navigation, edgeOnly: edgeOnly)
        }
    }

    final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        private weak var navigation: UINavigationController?
        private weak var previousDelegate: (any UIGestureRecognizerDelegate)?
        private var edgeOnly = false
        private var installed = false

        func install(on navigation: UINavigationController, edgeOnly: Bool) {
            self.edgeOnly = edgeOnly
            if !installed || self.navigation !== navigation {
                restore()
                self.navigation = navigation
                previousDelegate = navigation.interactivePopGestureRecognizer?.delegate
                installed = true
            }
            navigation.interactivePopGestureRecognizer?.isEnabled = true
            navigation.interactivePopGestureRecognizer?.delegate = self
        }

        func restore() {
            guard installed else { return }
            navigation?.interactivePopGestureRecognizer?.delegate = previousDelegate
            navigation = nil
            previousDelegate = nil
            installed = false
        }

        func gestureRecognizerShouldBegin(_ gestureRecognizer: UIGestureRecognizer) -> Bool {
            guard let navigation, navigation.viewControllers.count > 1 else { return false }
            guard edgeOnly, let view = gestureRecognizer.view else { return true }
            let x = gestureRecognizer.location(in: view).x
            return x <= 32 || x >= view.bounds.width - 32
        }
    }
}

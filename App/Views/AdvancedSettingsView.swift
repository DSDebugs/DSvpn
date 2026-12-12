import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct AdvancedSettingsView: View {
    var model: VPNModel

    private enum ActiveAlert {
        case validation(String)

        func title(_ t: (LocalizedText) -> String) -> String {
            switch self {
            case .validation: return t("设置提示")
            }
        }

        func message(_ t: (LocalizedText) -> String) -> String {
            switch self {
            case .validation(let text): return text
            }
        }

        func buttonLabel(_ t: (LocalizedText) -> String) -> String {
            switch self {
            case .validation: return t("好")
            }
        }
    }

    @State private var activeAlert: ActiveAlert?
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private var resolverSubtitle: String {
        let selectedID = model.settings.selectedDNSID
        if selectedID == "adguard" { return t("AdGuard 去广告加密") }
        if selectedID == "google" { return t("Google 加密解析") }
        if let entry = model.settings.customDNSEntries.first(where: { $0.id.uuidString == selectedID }) {
            return entry.name
        }
        let trimmed = model.settings.customDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return t("自动无日志加密 (Quad9)") }
        if trimmed.contains("adguard") { return t("AdGuard 去广告加密") }
        if trimmed.contains("dns.google") { return t("Google 加密解析") }
        if let first = trimmed.split(whereSeparator: { $0.isWhitespace || $0 == "," }).first {
            let text = String(first)
            if let host = URLComponents(string: text)?.host, !host.isEmpty { return host }
            return text
        }
        return trimmed
    }

    private var isDefaultResolver: Bool {
        model.settings.selectedDNSID == "quad9" && model.settings.customDNS.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    // Section 1: 账号与节点
                    SettingsBentoSection(title: t("账号与节点")) {
                        NavigationLink {
                            NodeAccountView(model: model)
                        } label: {
                            HStack(spacing: 12) {
                                SettingsGlassBadge(systemName: "person.crop.circle.fill", tint: DSTheme.sapphire)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(t("节点账号"))
                                        .font(.body.weight(.medium))
                                        .foregroundStyle(Color(.label))
                                    Text(t(LocalizedText(model.activeAccountSummary)))
                                        .font(.caption)
                                        .foregroundStyle(Color(.secondaryLabel))
                                        .lineLimit(1)
                                }
                                Spacer(minLength: 8)
                                softPill(
                                    text: t(LocalizedText(model.settings.accountMode.label)),
                                    tint: model.settings.accountMode == .personal ? DSTheme.sapphire : Color(red: 0.35, green: 0.62, blue: 1.0)
                                )
                                chevronIcon
                            }
                            .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                            .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("nodeAccountRow")

                        SettingsHairlineDivider()

                        NavigationLink {
                            GLaDOSSubscriptionsView(model: model)
                        } label: {
                            HStack(spacing: 12) {
                                SettingsGlassBadge(systemName: "externaldrive.connected.to.line.below.fill", tint: .purple)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("AnyTLS 节点")
                                        .font(.body.weight(.medium))
                                        .foregroundStyle(Color(.label))
                                    Text(model.gladosSummaryLabel)
                                        .font(.caption)
                                        .foregroundStyle(Color(.secondaryLabel))
                                        .lineLimit(1)
                                }
                                Spacer(minLength: 8)
                                chevronIcon
                            }
                            .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                            .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("gladosSubscriptionsRow")
                    }

                    // Section 1.5: 路由与分流
                    SettingsBentoSection(title: t("路由与分流")) {
                        NavigationLink {
                            SplitRulesView(model: model)
                        } label: {
                            HStack(spacing: 12) {
                                SettingsGlassBadge(systemName: "map.fill", tint: .red)
                                Text(t("分流规则"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 8)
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
                            .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                            .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("splitRulesRow")
                    }

                    // Section 2: 网络设置
                    SettingsBentoSection(title: t("网络设置")) {
                        NavigationLink {
                            ResolverSettingsView(model: model)
                        } label: {
                            HStack(spacing: 12) {
                                SettingsGlassBadge(systemName: "server.rack", tint: .teal)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(t("解析服务器"))
                                        .font(.body.weight(.medium))
                                        .foregroundStyle(Color(.label))
                                    Text(resolverSubtitle)
                                        .font(.caption)
                                        .foregroundStyle(Color(.secondaryLabel))
                                        .lineLimit(1)
                                }
                                Spacer(minLength: 8)
                                Text(t(isDefaultResolver ? "默认" : "自定义"))
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                chevronIcon
                            }
                            .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                            .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("resolverRow")

                        SettingsHairlineDivider()

                        HStack(spacing: 12) {
                            SettingsGlassBadge(systemName: "globe", tint: .pink)
                            Text(t("网络类型"))
                                .font(.body.weight(.medium))
                                .foregroundStyle(Color(.label))
                            Spacer(minLength: 8)
                            HStack(spacing: 2) {
                                ForEach(IPAddressFamily.allCases) { family in
                                    let selected = model.settings.addressFamily == family
                                    Button {
                                        guard model.canChangeProtocol, model.settings.addressFamily != family else { return }
                                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                        var value = model.settings
                                        value.addressFamily = family
                                        apply(value)
                                    } label: {
                                        Text(family.label)
                                            .font(.caption.weight(selected ? .semibold : .regular))
                                            .foregroundStyle(selected ? .white : Color(.secondaryLabel))
                                            .padding(.horizontal, 12)
                                            .padding(.vertical, 6)
                                            .background(
                                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                                    .fill(selected ? DSTheme.sapphire : Color.clear)
                                            )
                                            .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                    .disabled(!model.canChangeProtocol)
                                }
                            }
                            .padding(3)
                            .background(
                                RoundedRectangle(cornerRadius: 9, style: .continuous)
                                    .fill(isDark ? Color.white.opacity(0.08) : Color(.tertiarySystemFill))
                            )
                            .opacity(model.canChangeProtocol ? 1 : 0.45)
                            .accessibilityIdentifier("addressFamilyPicker")
                        }
                        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                        .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)

                        SettingsHairlineDivider()

                        HStack(spacing: 12) {
                            SettingsGlassBadge(systemName: "bolt.shield.fill", tint: DSTheme.emerald)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(t("断网自动重连"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Text(t("切网或系统回收后自动重连，无需打开应用"))
                                    .font(.caption)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(2)
                            }
                            Spacer(minLength: 8)
                            Toggle("", isOn: Binding(
                                get: { model.settings.onDemandEnabled },
                                set: { enabled in
                                    var value = model.settings
                                    value.onDemandEnabled = enabled
                                    apply(value)
                                }
                            ))
                            .labelsHidden()
                            .tint(DSTheme.sapphire)
                            .accessibilityIdentifier("onDemandToggle")
                        }
                        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                        .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(t("高级选项"))
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { model.refreshPersonalAccount() }
        .alert(
            activeAlert?.title(t) ?? "",
            isPresented: Binding(
                get: { activeAlert != nil },
                set: { if !$0 { activeAlert = nil } }
            )
        ) {
            Button(activeAlert?.buttonLabel(t) ?? t("知道了")) { activeAlert = nil }
        } message: {
            Text(activeAlert?.message(t) ?? "")
        }
        .preferredColorScheme(model.settings.theme.colorScheme)
    }

    private var chevronIcon: some View {
        Image(systemName: "chevron.right")
            .font(.caption.weight(.semibold))
            .foregroundStyle(Color(.tertiaryLabel))
    }

    private func softPill(text: String, tint: Color) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(tint)
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(Capsule().fill(tint.opacity(isDark ? 0.20 : 0.14)))
    }

    private func apply(_ value: UserSettings) {
        guard value != model.settings else { return }
        do { try model.applySettings(value) } catch { activeAlert = .validation(error.localizedDescription) }
    }
}

struct DiagnosticsView: View {
    var model: VPNModel
    @State private var report: String?
    @State private var document: DiagnosticsDocument?
    @State private var exporting = false
    @State private var exportError: String?
    @State private var copied = false
    @State private var copyResetTask: Task<Void, Never>?
    @State private var hasLogs = false
    @State private var clearing = false
    @State private var cleared = false
    @State private var confirmClearLogs = false
    @State private var clearResetTask: Task<Void, Never>?
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private var connectionStatusLabel: String {
        if model.connected { return t("已连接") }
        if model.active { return t("连接中") }
        return t("未连接")
    }

    private var connectionStatusTint: Color {
        if model.connected { return DSTheme.emerald }
        if model.active { return .orange }
        return Color(.secondaryLabel)
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    // Section 1: 运行概览 (2x2 Bento summary)
                    VStack(alignment: .leading, spacing: SettingsBentoMetrics.headerToCardSpacing) {
                        Text(t("运行概览"))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 6)

                        LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                            overviewTile(
                                title: t("内核引擎"),
                                value: "Rust-lwIP-V4 · 4.0",
                                icon: "cpu",
                                tint: DSTheme.sapphire
                            )
                            overviewTile(
                                title: t("当前状态"),
                                value: connectionStatusLabel,
                                icon: "antenna.radiowaves.left.and.right",
                                tint: connectionStatusTint
                            )
                            overviewTile(
                                title: t("协议与网络"),
                                value: "\(model.effectiveSettings.tunnelProtocol.rawValue.uppercased()) · \(model.effectiveSettings.addressFamily.label)",
                                icon: "network",
                                tint: .teal
                            )
                            overviewTile(
                                title: t("缓存状态"),
                                value: "\(model.cache?.results.count ?? 0) \(t("条线路"))",
                                icon: "clock.fill",
                                tint: .orange
                            )
                        }
                    }

                    // Section 2: 实时日志
                    VStack(alignment: .leading, spacing: SettingsBentoMetrics.headerToCardSpacing) {
                        HStack(spacing: 8) {
                            Text(t("实时日志"))
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button {
                                confirmClearLogs = true
                            } label: {
                                HStack(spacing: 4) {
                                    Image(systemName: cleared ? "checkmark" : "trash")
                                        .font(.system(size: 10.5, weight: .semibold))
                                    Text(t(cleared ? "已清除" : "清除"))
                                        .font(.caption.weight(.semibold))
                                }
                                .foregroundStyle(
                                    cleared
                                        ? DSTheme.emerald
                                        : (hasLogs ? Color.red : Color(.tertiaryLabel))
                                )
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4)
                                .background(
                                    Capsule()
                                        .fill(
                                            (cleared ? DSTheme.emerald : (hasLogs ? Color.red : Color(.secondaryLabel)))
                                                .opacity(isDark ? (hasLogs || cleared ? 0.18 : 0.10) : (hasLogs || cleared ? 0.12 : 0.08))
                                        )
                                )
                            }
                            .buttonStyle(.plain)
                            .disabled(clearing || (!hasLogs && !cleared))
                            .accessibilityIdentifier("diagnosticClearButton")

                            Button {
                                let text = report ?? model.diagnosticsOverview
                                UIPasteboard.general.setItems(
                                    [[UTType.utf8PlainText.identifier: text]],
                                    options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)]
                                )
                                copied = true
                                copyResetTask?.cancel()
                                copyResetTask = Task {
                                    try? await Task.sleep(for: .seconds(1.5))
                                    guard !Task.isCancelled else { return }
                                    copied = false
                                }
                            } label: {
                                HStack(spacing: 4) {
                                    Image(systemName: copied ? "checkmark" : "doc.on.doc")
                                        .font(.system(size: 10.5, weight: .semibold))
                                    Text(t(copied ? "已复制" : "复制全部"))
                                        .font(.caption.weight(.semibold))
                                }
                                .foregroundStyle(copied ? DSTheme.emerald : DSTheme.sapphire)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4)
                                .background(
                                    Capsule()
                                        .fill((copied ? DSTheme.emerald : DSTheme.sapphire).opacity(isDark ? 0.18 : 0.12))
                                )
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.horizontal, 6)

                        DiagnosticsTextView(text: report ?? model.diagnosticsOverview)
                            .frame(minHeight: 360)
                            .padding(12)
                            .background(SettingsBentoCardSurface())
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(t("连接诊断"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Menu {
                    Button {
                        if let report {
                            UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: report]], options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)])
                            copied = true
                                copyResetTask?.cancel()
                                copyResetTask = Task {
                                    try? await Task.sleep(for: .seconds(1.5))
                                    guard !Task.isCancelled else { return }
                                    copied = false
                                }
                        }
                    } label: {
                        Label(t("复制到剪贴板"), systemImage: "doc.on.doc")
                    }
                    .disabled(report == nil)
                    Button {
                        if let report {
                            document = DiagnosticsDocument(text: report)
                            exporting = true
                        }
                    } label: {
                        Label(t("导出为文件"), systemImage: "doc")
                    }
                    .disabled(report == nil)
                    Divider()
                    Button(role: .destructive) {
                        confirmClearLogs = true
                    } label: {
                        Label(t("清除日志"), systemImage: "trash")
                    }
                    .disabled(clearing || !hasLogs)
                } label: {
                    Image(systemName: "square.and.arrow.up")
                }
                .accessibilityLabel(t("共享"))
                .accessibilityIdentifier("diagnosticShareMenu")
            }
        }
        .fileExporter(
            isPresented: $exporting,
            document: document,
            contentType: .plainText,
            defaultFilename: "DSVPN-Diagnostics"
        ) { result in
            if case .failure(let error) = result { exportError = error.localizedDescription }
        }
        .alert(
            t("导出诊断失败"),
            isPresented: Binding(get: { exportError != nil }, set: { if !$0 { exportError = nil } })
        ) {
            Button(t("好")) { exportError = nil }
        } message: {
            Text(exportError ?? "")
        }
        .alert(
            t("清除全部诊断日志？"),
            isPresented: $confirmClearLogs
        ) {
            Button(t("取消"), role: .cancel) {}
            Button(t("清除日志"), role: .destructive) {
                Task { await performClearLogs() }
            }
        } message: {
            Text(t("将清空主程序、优选与隧道的历史日志，不影响当前连接与节点缓存。"))
        }
        .task {
            while !Task.isCancelled {
                let snapshot = await model.diagnosticsReport()
                let logsPresent = await model.hasDiagnosticsLogs()
                guard !Task.isCancelled else { return }
                report = snapshot
                hasLogs = logsPresent
                do { try await Task.sleep(for: .seconds(3)) }
                catch { return }
            }
        }
        .onDisappear {
            copyResetTask?.cancel()
            clearResetTask?.cancel()
        }
        .preferredColorScheme(model.settings.theme.colorScheme)
    }

    private func performClearLogs() async {
        guard !clearing else { return }
        clearing = true
        defer { clearing = false }
        let snapshot = await model.clearDiagnosticsLogs()
        let remaining = await model.hasDiagnosticsLogs()
        report = snapshot
        hasLogs = remaining
        cleared = true
        UINotificationFeedbackGenerator().notificationOccurred(.success)
        clearResetTask?.cancel()
        clearResetTask = Task {
            try? await Task.sleep(for: .seconds(1.6))
            guard !Task.isCancelled else { return }
            cleared = false
        }
    }

    private func overviewTile(title: String, value: String, icon: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                SettingsGlassBadge(systemName: icon, tint: tint, size: 24, cornerRadius: 7, iconSize: 11)
                Text(title)
                    .font(.caption)
                    .foregroundStyle(Color(.secondaryLabel))
                Spacer()
            }
            Text(value)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(Color(.label))
                .lineLimit(1)
                .monospacedDigit()
        }
        .padding(14)
        .background(SettingsBentoCardSurface())
    }
}

private struct DiagnosticsTextView: UIViewRepresentable {
    let text: String

    func makeUIView(context: Context) -> UITextView {
        let view = UITextView(frame: .zero, textContainer: nil)
        view.isEditable = false
        view.isSelectable = true
        view.isScrollEnabled = false
        view.backgroundColor = .clear
        view.textColor = .secondaryLabel
        view.font = UIFontMetrics(forTextStyle: .caption2).scaledFont(for: .monospacedSystemFont(ofSize: 11.5, weight: .regular))
        view.adjustsFontForContentSizeCategory = true
        view.textContainerInset = UIEdgeInsets(top: 4, left: 4, bottom: 4, right: 4)
        view.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        view.accessibilityIdentifier = "diagnosticText"
        return view
    }

    func updateUIView(_ view: UITextView, context: Context) {
        guard view.text != text else { return }
        let selection = view.selectedRange
        view.text = text
        view.accessibilityLabel = text
        if selection.length > 0, NSMaxRange(selection) <= text.utf16.count { view.selectedRange = selection }
    }
}

private struct DiagnosticsDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.plainText] }
    let text: String

    init(text: String) { self.text = text }

    init(configuration: ReadConfiguration) throws {
        guard let data = configuration.file.regularFileContents else { throw CocoaError(.fileReadCorruptFile) }
        text = String(decoding: data, as: UTF8.self)
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}

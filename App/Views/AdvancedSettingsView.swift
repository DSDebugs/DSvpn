import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct AdvancedSettingsView: View {
    var model: VPNModel

    private enum HelpTopic: Hashable {
        case privacy

        var title: LocalizedText { "隐私保护说明" }

        var message: LocalizedText {
            "• 关闭：仅使用普通网址解析，适合公司或校园内网排查故障时临时使用。\n\n• 标准（推荐）：全程加密网址解析，隐藏访问记录，避免服务商与运营商窥探，不影响网速和局域网设备。\n\n• 强力：在标准保护基础上开启断线锁网，VPN 意外中断时自动阻断流量防偷跑，但可能影响隔空投送、投屏或局域网设备访问。"
        }
    }

    private enum ActiveAlert {
        case validation(String)
        case help(HelpTopic)

        func title(_ t: (LocalizedText) -> String) -> String {
            switch self {
            case .validation: return t("设置提示")
            case .help(let topic): return t(topic.title)
            }
        }

        func message(_ t: (LocalizedText) -> String) -> String {
            switch self {
            case .validation(let text): return text
            case .help(let topic): return t(topic.message)
            }
        }

        func buttonLabel(_ t: (LocalizedText) -> String) -> String {
            switch self {
            case .validation: return t("好")
            case .help: return t("知道了")
            }
        }
    }

    @State private var activeAlert: ActiveAlert?
    @Environment(\.colorScheme) private var colorScheme

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private var cardBackground: Color {
        colorScheme == .dark ? Color(red: 0.095, green: 0.102, blue: 0.125) : Color(.secondarySystemGroupedBackground)
    }

    private var cardBorder: Color {
        colorScheme == .dark ? Color.white.opacity(0.08) : Color.black.opacity(0.06)
    }

    private var dividerColor: Color {
        colorScheme == .dark ? Color.white.opacity(0.07) : Color.black.opacity(0.07)
    }

    private func privacyTint(for mode: UserSettings.PrivacyProtectionMode) -> Color {
        switch mode {
        case .off: return Color(.systemGray)
        case .standard: return DSTheme.sapphire
        case .strict: return .orange
        }
    }

    private var resolverSubtitle: String {
        let trimmed = model.settings.customDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return t("自动无日志加密 (Quad9)") }
        if trimmed.contains("adguard") { return "AdGuard 去广告加密" }
        if trimmed.contains("dns.google") { return "Google 加密解析" }
        if let first = trimmed.split(whereSeparator: { $0.isWhitespace || $0 == "," }).first {
            let text = String(first)
            if let host = URLComponents(string: text)?.host, !host.isEmpty { return host }
            return text
        }
        return trimmed
    }

    private var isDefaultResolver: Bool {
        model.settings.customDNS.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                // Section 1: 账号与节点
                VStack(alignment: .leading, spacing: 8) {
                    sectionHeader("账号与节点")
                    VStack(spacing: 0) {
                    NavigationLink {
                        NodeAccountView(model: model)
                    } label: {
                        HStack(spacing: 13) {
                            RefinedIconBadge(
                                systemName: "person.crop.circle.fill",
                                topColor: Color(red: 0.28, green: 0.62, blue: 1.0),
                                bottomColor: DSTheme.sapphire
                            )
                            VStack(alignment: .leading, spacing: 3) {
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
                            Image(systemName: "chevron.right")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(Color(.tertiaryLabel))
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 14)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("nodeAccountRow")

                    Divider()
                        .background(dividerColor)
                        .padding(.leading, 62)

                    NavigationLink {
                        ExitProxySettingsView(model: model)
                    } label: {
                        HStack(spacing: 13) {
                            RefinedIconBadge(
                                systemName: "arrow.triangle.branch",
                                topColor: Color(red: 0.62, green: 0.44, blue: 1.0),
                                bottomColor: Color(red: 0.45, green: 0.28, blue: 0.88)
                            )
                            VStack(alignment: .leading, spacing: 3) {
                                Text(t("双跳出口"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Text(model.settings.hasActiveExitProxy ? model.settings.exitProxySummaryText : t("经 WARP 转发至自建落地节点"))
                                    .font(.caption)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                            }
                            Spacer(minLength: 8)
                            softPill(
                                text: model.settings.hasActiveExitProxy ? t("已启用") : t("关闭"),
                                tint: model.settings.hasActiveExitProxy ? Color(red: 0.56, green: 0.38, blue: 0.96) : Color(.systemGray)
                            )
                            Image(systemName: "chevron.right")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(Color(.tertiaryLabel))
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 14)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("exitProxyRow")
                    }
                    .background(cardSurface)
                }

                // Section 2: 隐私与网络
                VStack(alignment: .leading, spacing: 8) {
                    sectionHeader("隐私与网络")
                    VStack(spacing: 0) {
                        // Row 1: 隐私保护 (Full-width 3-segment control)
                        VStack(alignment: .leading, spacing: 12) {
                            HStack(spacing: 13) {
                                RefinedIconBadge(
                                    systemName: "shield.lefthalf.filled",
                                    topColor: Color(red: 0.38, green: 0.44, blue: 0.98),
                                    bottomColor: Color(red: 0.25, green: 0.32, blue: 0.88)
                                )
                                HStack(spacing: 5) {
                                    Text(t("隐私保护"))
                                        .font(.body.weight(.medium))
                                        .foregroundStyle(Color(.label))
                                    Button {
                                        activeAlert = .help(.privacy)
                                    } label: {
                                        Image(systemName: "info.circle")
                                            .font(.system(size: 14, weight: .regular))
                                            .foregroundStyle(Color(.tertiaryLabel))
                                            .frame(width: 24, height: 24)
                                            .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityLabel(t("隐私保护说明"))
                                }
                                Spacer(minLength: 8)
                                softPill(
                                    text: t(LocalizedText(model.settings.privacyMode.badgeLabel)),
                                    tint: privacyTint(for: model.settings.privacyMode)
                                )
                            }

                            HStack(spacing: 4) {
                                ForEach(UserSettings.PrivacyProtectionMode.allCases) { mode in
                                    let selected = model.settings.privacyMode == mode
                                    Button {
                                        guard model.settings.privacyMode != mode else { return }
                                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                        var value = model.settings
                                        value.privacyMode = mode
                                        value.doNotSetDNS = false
                                        value.mtu = 0
                                        apply(value)
                                    } label: {
                                        Text(t(LocalizedText(mode.label)))
                                            .font(.subheadline.weight(selected ? .semibold : .regular))
                                            .foregroundStyle(selected ? Color.white : Color(.secondaryLabel))
                                            .frame(maxWidth: .infinity)
                                            .padding(.vertical, 8)
                                            .background(
                                                RoundedRectangle(cornerRadius: 9, style: .continuous)
                                                    .fill(selected ? privacyTint(for: mode) : Color.clear)
                                            )
                                            .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityIdentifier("privacyMode_\(mode.rawValue)")
                                }
                            }
                            .padding(3)
                            .background(
                                RoundedRectangle(cornerRadius: 11, style: .continuous)
                                    .fill(Color(.tertiarySystemFill))
                            )
                            .accessibilityIdentifier("privacyModePicker")

                            Text(t(LocalizedText(model.settings.privacyMode.summaryText)))
                                .font(.caption)
                                .foregroundStyle(model.settings.privacyMode == .strict ? Color.orange : Color(.secondaryLabel))
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 15)

                        hairlineDivider

                        // Row 2: 解析服务器 (Dedicated preset + custom sub-page)
                        NavigationLink {
                            ResolverSettingsView(model: model)
                        } label: {
                            HStack(spacing: 13) {
                                RefinedIconBadge(
                                    systemName: "server.rack",
                                    topColor: Color(red: 0.22, green: 0.80, blue: 0.74),
                                    bottomColor: Color(red: 0.12, green: 0.62, blue: 0.60)
                                )
                                VStack(alignment: .leading, spacing: 3) {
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
                                Image(systemName: "chevron.right")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(Color(.tertiaryLabel))
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 14)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("resolverRow")

                        hairlineDivider

                        // Row 3: 网络类型 (Inline 1-tap IPv4 | IPv6 toggle)
                        HStack(spacing: 13) {
                            RefinedIconBadge(
                                systemName: "globe",
                                topColor: Color(red: 0.98, green: 0.36, blue: 0.56),
                                bottomColor: Color(red: 0.84, green: 0.22, blue: 0.44)
                            )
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
                                            .foregroundStyle(selected ? Color(.label) : Color(.secondaryLabel))
                                            .padding(.horizontal, 12)
                                            .padding(.vertical, 6)
                                            .background(
                                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                                    .fill(selected ? Color(.secondarySystemFill) : Color.clear)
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
                                    .fill(Color(.tertiarySystemFill))
                            )
                            .opacity(model.canChangeProtocol ? 1 : 0.45)
                            .accessibilityIdentifier("addressFamilyPicker")
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 13)

                        hairlineDivider

                        // Row 4: 断网自动重连 (iOS On-Demand)
                        HStack(spacing: 13) {
                            RefinedIconBadge(
                                systemName: "bolt.shield.fill",
                                topColor: Color(red: 0.20, green: 0.78, blue: 0.45),
                                bottomColor: Color(red: 0.10, green: 0.60, blue: 0.36)
                            )
                            VStack(alignment: .leading, spacing: 3) {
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
                        .padding(.horizontal, 16)
                        .padding(.vertical, 13)
                    }
                    .background(cardSurface)
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .padding(.bottom, 28)
        }
        .scrollIndicators(.hidden)
        .background(Color(.systemGroupedBackground).ignoresSafeArea())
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
    }

    private func sectionHeader(_ title: LocalizedText) -> some View {
        Text(t(title))
            .font(.caption.weight(.medium))
            .foregroundStyle(Color(.secondaryLabel))
            .padding(.leading, 14)
    }

    private var cardSurface: some View {
        RoundedRectangle(cornerRadius: 18, style: .continuous)
            .fill(cardBackground)
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(cardBorder, lineWidth: 0.6)
            )
    }

    private var hairlineDivider: some View {
        Rectangle()
            .fill(dividerColor)
            .frame(height: 0.5)
            .padding(.leading, 61)
    }

    private func softPill(text: String, tint: Color) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(tint)
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(Capsule().fill(tint.opacity(0.16)))
    }

    private func apply(_ value: UserSettings) {
        guard value != model.settings else { return }
        do { try model.applySettings(value) } catch { activeAlert = .validation(error.localizedDescription) }
    }
}

// MARK: - Refined Gradient Icon Badge

struct RefinedIconBadge: View {
    let systemName: String
    let topColor: Color
    let bottomColor: Color

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(LinearGradient(colors: [topColor, bottomColor], startPoint: .topLeading, endPoint: .bottomTrailing))
            Image(systemName: systemName)
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(.white)
        }
        .frame(width: 32, height: 32)
    }
}

struct DiagnosticsView: View {
    var model: VPNModel
    @State private var report: String?
    @State private var document: DiagnosticsDocument?
    @State private var exporting = false
    @State private var exportError: String?

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        DiagnosticsTextView(text: report ?? model.diagnosticsOverview)
            .navigationTitle(t("连接诊断"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Menu {
                        Button {
                            if let report { UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: report]], options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)]) }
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
            .task {
                while !Task.isCancelled {
                    let snapshot = await model.diagnosticsReport()
                    guard !Task.isCancelled else { return }
                    report = snapshot
                    do { try await Task.sleep(for: .seconds(3)) }
                    catch { return }
                }
            }
    }
}

private struct DiagnosticsTextView: UIViewRepresentable {
    let text: String

    func makeUIView(context: Context) -> UITextView {
        let view = UITextView(frame: .zero, textContainer: nil)
        view.isEditable = false
        view.isSelectable = true
        view.backgroundColor = .clear
        view.textColor = .label
        view.font = UIFontMetrics(forTextStyle: .caption1).scaledFont(for: .monospacedSystemFont(ofSize: 12, weight: .regular))
        view.adjustsFontForContentSizeCategory = true
        view.textContainerInset = UIEdgeInsets(top: 16, left: 12, bottom: 16, right: 12)
        view.layoutManager.allowsNonContiguousLayout = true
        view.accessibilityIdentifier = "diagnosticText"
        return view
    }

    func updateUIView(_ view: UITextView, context: Context) {
        guard view.text != text else { return }
        let offset = view.contentOffset
        let selection = view.selectedRange
        view.text = text
        view.accessibilityLabel = text
        if selection.length > 0, NSMaxRange(selection) <= text.utf16.count { view.selectedRange = selection }
        view.setContentOffset(offset, animated: false)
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

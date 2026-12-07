import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct AdvancedSettingsView: View {
    var model: VPNModel
    private enum InputField: Hashable, CaseIterable { case mtu, dns }
    private enum CacheDurationOption: Hashable, CaseIterable {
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

    private enum HelpTopic: Hashable {
        case dnsLeak, addressFamily, customDNS, mtu, cacheDuration, autoConnect, exportNodes, diagnostics

        var title: LocalizedText {
            switch self {
            case .dnsLeak: return "DNS 防泄漏说明"
            case .addressFamily: return "网络协议栈说明"
            case .customDNS: return "自定义 DNS 说明"
            case .mtu: return "MTU 说明"
            case .cacheDuration: return "缓存有效期说明"
            case .autoConnect: return "优选后自动连接说明"
            case .exportNodes: return "导出节点配置说明"
            case .diagnostics: return "连接诊断说明"
            }
        }

        var message: LocalizedText {
            switch self {
            case .dnsLeak:
                return "作用：强制域名解析走加密隧道，防止本地运营商窥探或污染 DNS。\n\n建议：日常保持开启；仅在访问公司或家庭内网特殊域名受阻时关闭。"
            case .addressFamily:
                return "作用：选择连接 Cloudflare 节点使用的 IP 协议版本。\n\n建议：默认选 IPv4 兼容性最好；仅在纯 IPv6 环境或 IPv4 受限时切换为 IPv6。"
            case .customDNS:
                return "作用：指定隧道内使用的 DNS 服务器（每行一个，最多 8 个）。\n\n建议：留空自动使用 1.1.1.1 即可；有去广告或指定解析需求时再填写。"
            case .mtu:
                return "作用：控制隧道单个数据包的最大字节数，影响传输效率与网络兼容性。\n\n建议：留空或填 0（自动 1280）最稳妥；若蜂窝网络下网页图片加载不全，可尝试 1280–1400。"
            case .cacheDuration:
                return "作用：控制优选节点的本地保留时长，过期后未连接时会自动重新扫描优选。\n\n建议：默认 7 天最省心；网络环境极稳定时可选 30 天或永不过期。"
            case .autoConnect:
                return "作用：节点优选完成后自动发起 VPN 连接。\n\n建议：习惯打开 App 自动连就开启；想先看延迟再手动连则保持关闭。"
            case .exportNodes:
                return "作用：将当前协议的已优选节点导出为 Clash 或 WireGuard 配置。\n\n建议：点击副标题切换格式，再点右侧「复制」即可导入其他客户端使用。"
            case .diagnostics:
                return "作用：查看实时隧道状态、内存占用、出口与完整运行日志。\n\n建议：日常无需打开；遇到连不上或异常时可进入导出日志用于排查。"
            }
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

    @FocusState private var focusedField: InputField?
    @State private var previousFocusedField: InputField?
    @State private var customDNS: String
    @State private var mtu: String
    @State private var inputErrors: [InputField: String] = [:]
    @State private var activeAlert: ActiveAlert?
    @State private var showingAddressFamilyPicker = false
    @State private var showingCacheDurationPicker = false
    @State private var showingDiagnostics = false
    @State private var exportFormat: NodeExportFormat = .clash
    @State private var exportCount = 0
    @State private var exportCopied = false
    @State private var exportAvailabilityError: String?

    private var exportFormats: [NodeExportFormat] { NodeExportFormat.available(for: model.settings.tunnelProtocol) }
    private var activeExportFormat: NodeExportFormat { exportFormats.contains(exportFormat) ? exportFormat : .clash }
    private var exportFamily: IPAddressFamily { model.settings.connectionSettings.addressFamily }
    private var exportKey: String { model.settings.protocolKey + ":" + exportFamily.rawValue }

    init(model: VPNModel) {
        self.model = model
        _customDNS = State(initialValue: model.settings.customDNS)
        _mtu = State(initialValue: model.settings.mtu == 0 ? "" : String(model.settings.mtu))
    }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        Form {
            // Section 1: 网络与 DNS
            Section {
                Toggle(isOn: Binding(
                    get: { model.settings.dnsLeakProtection },
                    set: { enabled in
                        var value = model.settings
                        value.dnsLeakProtection = enabled
                        value.doNotSetDNS = false
                        apply(value)
                    }
                )) {
                    HStack(spacing: 12) {
                        SettingsIconBadge(systemName: "shield.fill", color: DSTheme.sapphire)
                        HStack(spacing: 5) {
                            Text(t("DNS 防泄漏"))
                                .foregroundStyle(Color(.label))
                            helpButton(.dnsLeak)
                        }
                    }
                }
                .tint(DSTheme.sapphire)
                .accessibilityIdentifier("dnsLeakSwitch")

                navRow(
                    title: "网络协议栈",
                    icon: "network",
                    iconColor: .pink,
                    topic: .addressFamily,
                    valueText: t(LocalizedText(model.settings.addressFamily.label)),
                    disabled: !model.canChangeProtocol
                ) {
                    showingAddressFamilyPicker = true
                }
                .accessibilityIdentifier("addressFamilyPicker")

                HStack(alignment: .top, spacing: 12) {
                    SettingsIconBadge(systemName: "server.rack", color: .teal)
                        .padding(.top, 2)
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 5) {
                            Text(t("自定义 DNS"))
                                .foregroundStyle(Color(.label))
                            helpButton(.customDNS)
                        }
                        TextField(t("留空默认 1.1.1.1"), text: $customDNS, axis: .vertical)
                            .font(.system(.caption, design: .monospaced))
                            .lineLimit(1...3)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .environment(\.layoutDirection, .leftToRight)
                            .focused($focusedField, equals: .dns)
                            .accessibilityIdentifier("customDNSField")
                    }
                }
                .padding(.vertical, 2)
                inputError(.dns)

                HStack(spacing: 12) {
                    SettingsIconBadge(systemName: "slider.horizontal.3", color: .purple)
                    HStack(spacing: 5) {
                        Text(t("MTU"))
                            .foregroundStyle(Color(.label))
                        helpButton(.mtu)
                    }
                    Spacer()
                    TextField(t("自动 (1280)"), text: $mtu)
                        .keyboardType(.numberPad)
                        .multilineTextAlignment(.trailing)
                        .frame(width: 110)
                        .foregroundStyle(Color(.secondaryLabel))
                        .focused($focusedField, equals: .mtu)
                        .accessibilityIdentifier("mtuField")
                }
                .contentShape(Rectangle())
                .onTapGesture { focusedField = .mtu }
                inputError(.mtu)
            } header: {
                Text(t("网络与 DNS"))
            }

            // Section 2: 缓存与连接
            Section {
                navRow(
                    title: "缓存有效期",
                    icon: "clock.fill",
                    iconColor: .orange,
                    topic: .cacheDuration,
                    valueText: t(LocalizedText(CacheDurationOption.from(settings: model.settings).label))
                ) {
                    showingCacheDurationPicker = true
                }
                .accessibilityIdentifier("cacheDurationPicker")

                Toggle(isOn: setting(\.autoConnectAfterOptimization)) {
                    HStack(spacing: 12) {
                        SettingsIconBadge(systemName: "link", color: DSTheme.emerald)
                        HStack(spacing: 5) {
                            Text(t("优选后自动连接"))
                                .foregroundStyle(Color(.label))
                            helpButton(.autoConnect)
                        }
                    }
                }
                .tint(DSTheme.sapphire)
                .accessibilityIdentifier("autoConnectAfterOptimizationSwitch")
            } header: {
                Text(t("缓存与连接"))
            }

            // Section 3: 工具
            Section {
                HStack(spacing: 12) {
                    SettingsIconBadge(systemName: "square.and.arrow.up", color: .indigo)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 5) {
                            Text(t("导出节点配置"))
                                .foregroundStyle(Color(.label))
                            helpButton(.exportNodes)
                        }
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
                                    Image(systemName: "chevron.up.chevron.down")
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
                            .padding(.horizontal, 12)
                            .padding(.vertical, 5)
                            .background(
                                Capsule().fill(
                                    (exportCount == 0 ? Color(.systemGray5) : (exportCopied ? DSTheme.emerald : DSTheme.sapphire).opacity(0.14))
                                )
                            )
                    }
                    .buttonStyle(.plain)
                    .disabled(exportCount == 0)
                    .accessibilityIdentifier("copyNodesButton")
                }

                navRow(
                    title: "连接诊断",
                    icon: "waveform.path.ecg",
                    iconColor: Color(.systemGray),
                    topic: .diagnostics,
                    valueText: nil
                ) {
                    showingDiagnostics = true
                }
                .accessibilityIdentifier("diagnosticsButton")
            } header: {
                Text(t("工具"))
            } footer: {
                if let err = exportAvailabilityError {
                    Text(err).accessibilityIdentifier("exportStatus")
                }
            }
        }
        .navigationTitle(t("高级选项"))
        .navigationBarTitleDisplayMode(.inline)
        .navigationDestination(isPresented: $showingAddressFamilyPicker) {
            SettingsSelectionList(
                title: t("网络协议栈"),
                choices: IPAddressFamily.allCases,
                selection: setting(\.addressFamily)
            ) { t(LocalizedText($0.label)) }
        }
        .navigationDestination(isPresented: $showingCacheDurationPicker) {
            SettingsSelectionList(
                title: t("缓存有效期"),
                choices: CacheDurationOption.allCases,
                selection: Binding(
                    get: { CacheDurationOption.from(settings: model.settings) },
                    set: { option in
                        var value = model.settings
                        switch option {
                        case .days3: value.cacheNeverExpires = false; value.cacheDays = 3
                        case .days7: value.cacheNeverExpires = false; value.cacheDays = 7
                        case .days14: value.cacheNeverExpires = false; value.cacheDays = 14
                        case .days30: value.cacheNeverExpires = false; value.cacheDays = 30
                        case .never: value.cacheNeverExpires = true
                        }
                        apply(value)
                    }
                )
            ) { t(LocalizedText($0.label)) }
        }
        .navigationDestination(isPresented: $showingDiagnostics) {
            DiagnosticsView(model: model)
        }
        .task(id: [mtu, customDNS]) {
            do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
            saveTextInputs()
        }
        .onChange(of: focusedField) { _, field in
            let previous = previousFocusedField
            previousFocusedField = field
            if let previous { saveTextInput(previous) }
        }
        .onDisappear { saveTextInputs() }
        .task(id: exportKey) { exportCopied = false; refreshExportCount() }
        .onChange(of: model.cache) { _, _ in refreshExportCount() }
        .toolbar {
            ToolbarItemGroup(placement: .keyboard) {
                Spacer()
                Button(t("完成")) {
                    UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
                }
                .accessibilityIdentifier("keyboardDone")
            }
        }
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

    private func helpButton(_ topic: HelpTopic) -> some View {
        Button {
            focusedField = nil
            activeAlert = .help(topic)
        } label: {
            Image(systemName: "info.circle")
                .font(.system(size: 14, weight: .regular))
                .foregroundStyle(Color(.tertiaryLabel))
                .frame(width: 24, height: 24)
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .accessibilityLabel(t(topic.title))
    }

    private func navRow(
        title: LocalizedText,
        icon: String,
        iconColor: Color,
        topic: HelpTopic,
        valueText: String?,
        disabled: Bool = false,
        action: @escaping () -> Void
    ) -> some View {
        HStack(spacing: 5) {
            Button {
                guard !disabled else { return }
                action()
            } label: {
                HStack(spacing: 12) {
                    SettingsIconBadge(systemName: icon, color: iconColor)
                    Text(t(title))
                        .foregroundStyle(Color(.label))
                }
                .opacity(disabled ? 0.45 : 1)
            }
            .buttonStyle(.borderless)
            .disabled(disabled)

            helpButton(topic)

            Button {
                guard !disabled else { return }
                action()
            } label: {
                HStack(spacing: 6) {
                    Spacer(minLength: 8)
                    if let valueText {
                        Text(valueText)
                            .foregroundStyle(Color(.secondaryLabel))
                            .lineLimit(1)
                    }
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Color(.tertiaryLabel))
                }
                .opacity(disabled ? 0.45 : 1)
                .contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
            .disabled(disabled)
        }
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
        } catch {
            activeAlert = .validation(error.localizedDescription)
            refreshExportCount()
        }
    }

    private func setting<Value>(_ keyPath: WritableKeyPath<UserSettings, Value>) -> Binding<Value> {
        Binding(
            get: { model.settings[keyPath: keyPath] },
            set: { newValue in
                saveTextInputs()
                var value = model.settings
                value[keyPath: keyPath] = newValue
                apply(value)
            }
        )
    }

    private func apply(_ value: UserSettings) {
        guard value != model.settings else { return }
        do { try model.applySettings(value) } catch { activeAlert = .validation(error.localizedDescription) }
    }

    @ViewBuilder private func inputError(_ field: InputField) -> some View {
        if let error = inputErrors[field] {
            Text(error).font(.caption).foregroundStyle(.red).accessibilityIdentifier("settingsInputError")
        }
    }

    private func saveTextInputs() {
        for field in InputField.allCases { saveTextInput(field) }
    }

    private func saveTextInput(_ field: InputField) {
        var value = model.settings
        do {
            switch field {
            case .mtu:
                let trimmed = mtu.trimmingCharacters(in: .whitespaces)
                if trimmed.isEmpty {
                    value.mtu = 0
                } else {
                    guard let number = Int(trimmed), number == 0 || (1280...1500).contains(number) else {
                        throw WARPError.message("MTU 请留空或填写 0（自动），或 1280–1500 的整数。")
                    }
                    value.mtu = number
                }
            case .dns:
                guard customDNS != model.settings.customDNS else { inputErrors[field] = nil; return }
                value.customDNS = customDNS
                _ = try value.dnsServers()
            }
            inputErrors[field] = nil
        } catch {
            inputErrors[field] = error.localizedDescription
            return
        }
        apply(value)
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

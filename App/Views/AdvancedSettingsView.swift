import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct AdvancedSettingsView: View {
    var model: VPNModel
    private enum InputField: Hashable, CaseIterable { case mtu, cacheDays, timeout, dns }
    @FocusState private var focusedField: InputField?
    @State private var previousFocusedField: InputField?
    @State private var customDNS: String
    @State private var inputErrors: [InputField: String] = [:]
    @State private var mtu: String
    @State private var cacheDays: String
    @State private var timeout: String
    @State private var strengthPosition: Double
    @State private var adjustingStrength = false
    @State private var validationError: String?
    @State private var exportFormat: NodeExportFormat = .clash
    @State private var exportCount = 0
    @State private var exportCopied = false
    @State private var exportAvailabilityError: String?
    @State private var confirmingResetIdentity = false

    private var exportFormats: [NodeExportFormat] { NodeExportFormat.available(for: model.settings.tunnelProtocol) }
    private var activeExportFormat: NodeExportFormat { exportFormats.contains(exportFormat) ? exportFormat : .clash }
    private var exportFamily: IPAddressFamily { model.settings.connectionSettings.addressFamily }
    private var exportKey: String { model.settings.protocolKey + ":" + exportFamily.rawValue }

    init(model: VPNModel) {
        self.model = model
        _strengthPosition = State(initialValue: Double(UserSettings.Strength.allCases.firstIndex(of: model.settings.strength) ?? 1))
        _customDNS = State(initialValue: model.settings.customDNS)
        _mtu = State(initialValue: String(model.settings.mtu))
        _cacheDays = State(initialValue: String(model.settings.cacheDays))
        _timeout = State(initialValue: String(model.settings.probeTimeout))
    }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        Form {
            // Section 1: 网络与 DNS
            Section {
                Toggle(t("DNS 防泄漏"), isOn: Binding(
                    get: { model.settings.dnsLeakProtection },
                    set: { enabled in
                        var value = model.settings
                        value.dnsLeakProtection = enabled
                        if enabled { value.doNotSetDNS = false }
                        apply(value)
                    }
                ))
                .tint(DSTheme.sapphire)
                .accessibilityIdentifier("dnsLeakSwitch")

                Toggle(t("不向隧道下发 DNS"), isOn: Binding(
                    get: { model.settings.doNotSetDNS },
                    set: { enabled in
                        var value = model.settings
                        value.doNotSetDNS = enabled
                        if enabled { value.dnsLeakProtection = false }
                        apply(value)
                    }
                ))
                .tint(DSTheme.sapphire)
                .accessibilityIdentifier("noDNSSwitch")

                VStack(alignment: .leading, spacing: 6) {
                    Text(t("自定义 DNS")).font(.subheadline)
                    dnsInput
                        .font(.system(.caption, design: .monospaced))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .environment(\.layoutDirection, .leftToRight)
                }
                .disabled(model.settings.doNotSetDNS)
                .opacity(model.settings.doNotSetDNS ? 0.45 : 1)
                inputError(.dns)

                if model.settings.activeLayers != nil {
                    HStack {
                        Text(t("地址族"))
                        Spacer()
                        Text("IPv4").foregroundStyle(.secondary)
                    }
                    .accessibilityIdentifier("addressFamilyPicker")
                } else {
                    choiceMenu("地址族", choices: IPAddressFamily.allCases, selection: setting(\.addressFamily)) {
                        t(LocalizedText($0.label))
                    }
                    .accessibilityIdentifier("addressFamilyPicker")
                }

                HStack {
                    Text(t("MTU"))
                    Spacer()
                    TextField("0", text: $mtu)
                        .keyboardType(.numberPad)
                        .multilineTextAlignment(.trailing)
                        .frame(width: 90)
                        .focused($focusedField, equals: .mtu)
                        .accessibilityIdentifier("mtuField")
                }
                .contentShape(Rectangle())
                .onTapGesture { focusedField = .mtu }
                inputError(.mtu)
            } header: {
                Text(t("网络与 DNS"))
            } footer: {
                Text(t("MTU 填 0 使用自动值 (1280)；每行一个 DNS，最多 8 个。"))
            }

            // Section 2: 节点缓存与优选
            Section {
                Toggle(t("缓存永不过期"), isOn: setting(\.cacheNeverExpires))
                    .tint(DSTheme.sapphire)
                    .accessibilityIdentifier("cacheNeverExpiresSwitch")

                HStack {
                    Text(t("缓存有效期"))
                    Spacer()
                    TextField(String(UserSettings.defaultCacheDays), text: $cacheDays)
                        .keyboardType(.numberPad)
                        .multilineTextAlignment(.trailing)
                        .frame(width: 72)
                        .focused($focusedField, equals: .cacheDays)
                        .accessibilityIdentifier("cacheDaysField")
                    Text(t("天")).foregroundStyle(.secondary)
                }
                .contentShape(Rectangle())
                .onTapGesture { focusedField = .cacheDays }
                .disabled(model.settings.cacheNeverExpires)
                .opacity(model.settings.cacheNeverExpires ? 0.45 : 1)
                inputError(.cacheDays)

                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text(t("优选强度"))
                        Spacer()
                        Text(t(LocalizedText(selectedStrength.label)))
                            .foregroundStyle(DSTheme.sapphire)
                            .accessibilityIdentifier("strengthValue")
                    }
                    Slider(value: $strengthPosition, in: 0...2, step: 1) { editing in
                        adjustingStrength = editing
                        if !editing { saveStrength() }
                    }
                    .tint(DSTheme.sapphire)
                    .accessibilityIdentifier("strengthSlider")
                }
                .padding(.vertical, 2)

                HStack {
                    Text(t("探测超时"))
                    Spacer()
                    TextField("5", text: $timeout)
                        .keyboardType(.numberPad)
                        .multilineTextAlignment(.trailing)
                        .frame(width: 64)
                        .focused($focusedField, equals: .timeout)
                        .accessibilityIdentifier("timeoutField")
                    Text(t("秒")).foregroundStyle(.secondary)
                }
                .contentShape(Rectangle())
                .onTapGesture { focusedField = .timeout }
                inputError(.timeout)

                Toggle(t("优选完成后自动连接"), isOn: setting(\.autoConnectAfterOptimization))
                    .tint(DSTheme.sapphire)
                    .accessibilityIdentifier("autoConnectAfterOptimizationSwitch")

                Button {
                    if model.scanning { model.stopScan() } else { model.scan() }
                } label: {
                    HStack {
                        Text(t(model.scanning ? "停止优选" : "立即重新优选"))
                            .foregroundStyle(model.scanning ? .red : DSTheme.sapphire)
                        Spacer()
                        if model.scanning {
                            ProgressView().controlSize(.small)
                        }
                    }
                }
                .disabled(!model.canOptimize && !model.scanning)
                .accessibilityIdentifier("scanButton")
            } header: {
                Text(t("节点缓存"))
            }

            // Section 3: 工具（导出 & 诊断）
            Section {
                HStack(spacing: 14) {
                    choiceMenu("导出节点配置", choices: exportFormats, selection: Binding(
                        get: { activeExportFormat },
                        set: { exportFormat = $0; exportCopied = false }
                    )) { $0.label }
                    .accessibilityIdentifier("exportFormatMenu")

                    Divider().frame(height: 18)

                    Button(t(exportCopied ? "已复制" : "复制")) { copyNodes() }
                        .buttonStyle(.borderless)
                        .foregroundStyle(exportCount == 0 ? Color.secondary : DSTheme.sapphire)
                        .opacity(exportCount == 0 ? 0.5 : 1)
                        .disabled(exportCount == 0)
                        .accessibilityIdentifier("copyNodesButton")
                }

                NavigationLink {
                    DiagnosticsView(model: model)
                } label: {
                    Label(t("连接诊断"), systemImage: "waveform.path.ecg")
                }
                .accessibilityIdentifier("diagnosticsButton")

                Button(role: .destructive) {
                    confirmingResetIdentity = true
                } label: {
                    Label(t("重置设备身份"), systemImage: "arrow.counterclockwise")
                        .foregroundStyle(.red)
                }
                .tint(.red)
                .disabled(model.switching || model.measuring)
                .accessibilityIdentifier("resetIdentityButton")
            } header: {
                Text(t("工具"))
            } footer: {
                Text(exportAvailabilityError ?? t("可复制本地缓存中的 \(exportCount) 个节点。"))
                    .accessibilityIdentifier("exportStatus")
            }
        }
        .navigationTitle(t("高级选项"))
        .navigationBarTitleDisplayMode(.inline)
        .task(id: [mtu, cacheDays, timeout, customDNS]) {
            do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
            saveTextInputs()
        }
        .onChange(of: focusedField) { _, field in
            let previous = previousFocusedField
            previousFocusedField = field
            if let previous { saveTextInput(previous) }
        }
        .onChange(of: model.settings.strength) { _, strength in
            if !adjustingStrength { strengthPosition = Double(UserSettings.Strength.allCases.firstIndex(of: strength) ?? 1) }
        }
        .onChange(of: model.settings.cacheNeverExpires) { _, enabled in
            if enabled {
                cacheDays = String(model.settings.cacheDays)
                inputErrors[.cacheDays] = nil
            }
        }
        .onDisappear { saveTextInputs(); saveStrength() }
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
            t("设置提示"),
            isPresented: Binding(
                get: { validationError != nil },
                set: { if !$0 { validationError = nil } }
            )
        ) {
            Button(t("好")) { validationError = nil }
        } message: {
            Text(validationError ?? "")
        }
        .alert(t("重置设备身份"), isPresented: $confirmingResetIdentity) {
            Button(t("取消"), role: .cancel) {}
            Button(t("确认重置"), role: .destructive) { model.resetIdentity() }
        } message: {
            Text(t("将清除当前 WARP 注册私钥与本地节点缓存，并重新注册新身份。"))
        }
    }

    private var dnsInput: some View {
        TextField(t("留空使用默认 DNS 1.1.1.1"), text: $customDNS, axis: .vertical)
            .lineLimit(1...4)
            .focused($focusedField, equals: .dns)
            .accessibilityIdentifier("customDNSField")
    }

    private var selectedStrength: UserSettings.Strength {
        UserSettings.Strength.allCases[min(2, max(0, Int(strengthPosition.rounded())))]
    }

    private func saveStrength() {
        guard model.settings.strength != selectedStrength else { return }
        var value = model.settings; value.strength = selectedStrength; apply(value)
    }

    private func choiceMenu<Value: Hashable>(
        _ title: LocalizedText,
        choices: [Value],
        selection: Binding<Value>,
        label: @escaping (Value) -> String
    ) -> some View {
        Menu {
            ForEach(choices, id: \.self) { choice in
                Button { selection.wrappedValue = choice } label: {
                    if choice == selection.wrappedValue { Label(label(choice), systemImage: "checkmark") }
                    else { Text(label(choice)) }
                }
            }
        } label: {
            HStack(spacing: 12) {
                Text(t(title)).foregroundStyle(Color.primary)
                Spacer(minLength: 12)
                Text(label(selection.wrappedValue)).lineLimit(1).fixedSize(horizontal: true, vertical: false).foregroundStyle(.secondary)
                Image(systemName: "chevron.up.chevron.down").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            }
            .contentShape(Rectangle())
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
            validationError = error.localizedDescription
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
        do { try model.applySettings(value) } catch { validationError = error.localizedDescription }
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
                guard let number = Int(mtu.trimmingCharacters(in: .whitespaces)), number == 0 || (1280...1500).contains(number) else {
                    throw WARPError.message("MTU 请填写 0（自动），或 1280–1500 的整数。")
                }
                value.mtu = number
            case .cacheDays:
                guard !value.cacheNeverExpires else { return }
                let text = cacheDays.trimmingCharacters(in: .whitespaces)
                let digits = text.compactMap(\.wholeNumberValue).filter { (0...9).contains($0) }
                guard digits.count == text.count, let number = Int(digits.map(String.init).joined()),
                      UserSettings.validCacheDays.contains(number) else {
                    throw WARPError.message("缓存有效期请输入 1 至 36500 天的整数。")
                }
                value.cacheDays = number
            case .timeout:
                guard let number = Int(timeout.trimmingCharacters(in: .whitespaces)), (1...30).contains(number) else {
                    throw WARPError.message("探测超时应为 1–30 秒。")
                }
                value.probeTimeout = number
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

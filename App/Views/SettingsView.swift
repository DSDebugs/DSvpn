import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct SettingsView: View {
    var model: VPNModel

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

    @State private var validationError: String?
    @State private var exportFormat: NodeExportFormat = .clash
    @State private var exportCount = 0
    @State private var exportCopied = false
    @State private var exportAvailabilityError: String?

    private var exportFormats: [NodeExportFormat] { NodeExportFormat.available(for: model.settings.tunnelProtocol) }
    private var activeExportFormat: NodeExportFormat { exportFormats.contains(exportFormat) ? exportFormat : .clash }
    private var exportFamily: IPAddressFamily { model.settings.connectionSettings.addressFamily }
    private var exportKey: String { model.settings.protocolKey + ":" + exportFamily.rawValue }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        Form {
            // Section 1: 通用
            Section {
                choiceRow("外观", icon: "sun.max.fill", iconColor: DSTheme.sapphire,
                          choices: UserSettings.Theme.allCases, selection: setting(\.theme)) {
                    t(LocalizedText($0.label))
                }
                .accessibilityIdentifier("themePicker")

                NavigationLink {
                    SplitRulesView(model: model)
                } label: {
                    HStack(spacing: 12) {
                        SettingsIconBadge(systemName: "map.fill", color: .red)
                        Text(t("分流规则"))
                            .foregroundStyle(Color(.label))
                        Spacer(minLength: 12)
                        Text("\(model.splitRuleConfig.enabledGroupCount) 组 · \(model.splitRuleConfig.finalAction.label)兜底")
                            .foregroundStyle(Color(.secondaryLabel))
                            .lineLimit(1)
                    }
                }
                .accessibilityIdentifier("splitRulesRow")

                NavigationLink {
                    AdvancedSettingsView(model: model)
                } label: {
                    HStack(spacing: 12) {
                        SettingsIconBadge(systemName: "slider.horizontal.3", color: DSTheme.sapphire)
                        Text(t("高级选项"))
                            .foregroundStyle(Color(.label))
                        Spacer(minLength: 12)
                        Text(t("DNS、协议栈与 MTU"))
                            .foregroundStyle(Color(.secondaryLabel))
                            .lineLimit(1)
                    }
                }
                .accessibilityIdentifier("advancedSettingsButton")
            } header: {
                Text(t("通用"))
            }

            // Section 2: 优选与连接
            Section {
                choiceRow("优选强度", icon: "gauge.with.dots.needle.67percent", iconColor: DSTheme.emerald,
                          choices: UserSettings.Strength.allCases, selection: setting(\.strength)) {
                    t(LocalizedText($0.label))
                }
                .accessibilityIdentifier("settingsStrengthPicker")

                choiceRow("缓存有效期", icon: "clock.fill", iconColor: .orange,
                          choices: CacheDurationOption.allCases, selection: cacheDurationBinding) {
                    t(LocalizedText($0.label))
                }
                .accessibilityIdentifier("cacheDurationPicker")

                Toggle(isOn: setting(\.autoConnectAfterOptimization)) {
                    HStack(spacing: 12) {
                        SettingsIconBadge(systemName: "link", color: DSTheme.emerald)
                        Text(t("优选后自动连接"))
                            .foregroundStyle(Color(.label))
                    }
                }
                .tint(DSTheme.sapphire)
                .accessibilityIdentifier("autoConnectAfterOptimizationSwitch")
            } header: {
                Text(t("优选与连接"))
            }

            // Section 3: 工具
            Section {
                NavigationLink {
                    TrafficStatsSettingsView(model: model)
                } label: {
                    HStack(spacing: 12) {
                        SettingsIconBadge(systemName: "chart.bar.fill", color: DSTheme.sapphire)
                        Text(t("流量统计"))
                            .foregroundStyle(Color(.label))
                        Spacer(minLength: 12)
                        Text(
                            model.settings.trafficStatsEnabled
                                ? "\(t(LocalizedText(model.settings.trafficDisplayPeriod.label))) · \(VPNModel.formatTraffic(model.configuredTrafficSummary.totalBytes))"
                                : t("已关闭")
                        )
                            .foregroundStyle(Color(.secondaryLabel))
                            .lineLimit(1)
                            .monospacedDigit()
                    }
                }
                .accessibilityIdentifier("trafficStatsSettingsButton")

                HStack(spacing: 12) {
                    SettingsIconBadge(systemName: "square.and.arrow.up", color: .indigo)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(t("导出节点配置"))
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

                NavigationLink {
                    DiagnosticsView(model: model)
                } label: {
                    HStack(spacing: 12) {
                        SettingsIconBadge(systemName: "waveform.path.ecg", color: Color(.systemGray))
                        Text(t("连接诊断"))
                            .foregroundStyle(Color(.label))
                    }
                }
                .accessibilityIdentifier("diagnosticsButton")
            } header: {
                Text(t("工具"))
            } footer: {
                if let err = exportAvailabilityError {
                    Text(err).accessibilityIdentifier("exportStatus")
                }
            }

            // Section 4: 关于
            Section {
                HStack(spacing: 12) {
                    SettingsIconBadge(systemName: "info.circle.fill", color: Color(.systemGray))
                    Text(t("版本"))
                        .foregroundStyle(Color(.label))
                    Spacer()
                    Text(model.shortVersionLabel)
                        .foregroundStyle(Color(.secondaryLabel))
                        .monospacedDigit()
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("versionRow")

                HStack(spacing: 12) {
                    SettingsIconBadge(systemName: "person.fill", color: .indigo)
                    Text(t("作者"))
                        .foregroundStyle(Color(.label))
                    Spacer()
                    Text(AppIdentity.author)
                        .foregroundStyle(Color(.secondaryLabel))
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("authorRow")
            } header: {
                Text(t("关于"))
            }
        }
        .id(model.settings.language)
        .disabled(model.switching || model.measuring || model.disconnectingForOptimization)
        .scrollIndicators(.hidden)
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

    private var cacheDurationBinding: Binding<CacheDurationOption> {
        Binding(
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
        } catch {
            validationError = error.localizedDescription
            refreshExportCount()
        }
    }

    private func choiceRow<Value: Hashable>(
        _ title: LocalizedText,
        icon: String,
        iconColor: Color,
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
                SettingsIconBadge(systemName: icon, color: iconColor)
                Text(t(title))
                    .foregroundStyle(Color(.label))
                Spacer(minLength: 12)
                Text(label(selection.wrappedValue))
                    .foregroundStyle(Color(.secondaryLabel))
                    .lineLimit(1)
            }
        }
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

/// Native push-in selection list that replaces popup `Menu` pickers in Settings/Advanced forms.
struct SettingsSelectionList<Value: Hashable>: View {
    let title: String
    let choices: [Value]
    @Binding var selection: Value
    let label: (Value) -> String
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        List {
            ForEach(choices, id: \.self) { choice in
                Button {
                    selection = choice
                    dismiss()
                } label: {
                    HStack {
                        Text(label(choice))
                            .foregroundStyle(Color(.label))
                        Spacer()
                        if choice == selection {
                            Image(systemName: "checkmark")
                                .font(.body.weight(.semibold))
                                .foregroundStyle(DSTheme.sapphire)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .scrollIndicators(.hidden)
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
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

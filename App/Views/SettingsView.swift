import SwiftUI
import UIKit

struct SettingsView: View {
    var model: VPNModel
    @State private var validationError: String?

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

                choiceRow("语言", icon: "globe", iconColor: .orange,
                          choices: AppLanguage.supported, selection: Binding(
                    get: { model.settings.language.resolved },
                    set: { setting(\.language).wrappedValue = $0 }
                )) { $0.resolved.nativeName }
                .accessibilityIdentifier("languagePicker")

                choiceRow("网络协议栈", icon: "network", iconColor: .pink,
                          choices: IPAddressFamily.allCases, selection: setting(\.addressFamily)) {
                    t(LocalizedText($0.label))
                }
                .disabled(!model.canChangeProtocol)
                .accessibilityIdentifier("settingsAddressFamilyPicker")

                choiceRow("优选强度", icon: "waveform.path.ecg", iconColor: DSTheme.emerald,
                          choices: UserSettings.Strength.allCases, selection: setting(\.strength)) {
                    t(LocalizedText($0.label))
                }
                .accessibilityIdentifier("settingsStrengthPicker")
            } header: {
                Text(t("通用"))
            }

            // Section 2: 内核与分流
            Section {
                HStack(spacing: 12) {
                    settingsIcon("bolt.shield.fill", color: .orange)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(t("隧道引擎"))
                            .foregroundStyle(Color(.label))
                        Text(t("Rust BoringTun · 零限速低内存"))
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))
                    }
                    Spacer()
                    Text(t("原生 L3"))
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(DSTheme.emerald)
                }
                .accessibilityIdentifier("tunnelEngineRow")

                choiceRow("直连区域", icon: "map.fill", iconColor: .red,
                          choices: RoutingRegion.allCases, selection: setting(\.routing.region)) { t($0.label) }
                    .disabled(!model.canChangeProtocol)
                    .accessibilityIdentifier("routingRegionPicker")
            } header: {
                Text(t("内核与分流"))
            } footer: {
                Text(t("智能分流采用 iOS 内核级直连路由表，零扩展内存占用，无需下载规则文件。"))
            }

            // Section 3: 更多
            Section {
                NavigationLink {
                    AdvancedSettingsView(model: model)
                } label: {
                    HStack(spacing: 12) {
                        settingsIcon("slider.horizontal.3", color: DSTheme.sapphire)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(t("高级设置"))
                                .foregroundStyle(Color(.label))
                            Text(t("DNS、MTU、节点缓存、导出与诊断"))
                                .font(.caption)
                                .foregroundStyle(Color(.secondaryLabel))
                        }
                        .padding(.vertical, 1)
                    }
                }
                .accessibilityIdentifier("advancedSettingsButton")

                NavigationLink {
                    TermsOfUseView(language: model.settings.language, agree: {})
                } label: {
                    HStack(spacing: 12) {
                        settingsIcon("doc.text.fill", color: .purple)
                        Text(t("使用条款"))
                            .foregroundStyle(Color(.label))
                    }
                }
                .accessibilityIdentifier("termsOfUseRow")

                HStack(spacing: 12) {
                    settingsIcon("info.circle.fill", color: Color(.systemGray))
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
                    settingsIcon("person.fill", color: .indigo)
                    Text(t("作者"))
                        .foregroundStyle(Color(.label))
                    Spacer()
                    Text(AppIdentity.author)
                        .foregroundStyle(Color(.secondaryLabel))
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("authorRow")
            } header: {
                Text(t("更多"))
            }
        }
        .id(model.settings.language)
        .disabled(model.switching || model.measuring || model.disconnectingForOptimization)
        .navigationTitle(t("设置"))
        .navigationBarTitleDisplayMode(.inline)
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

    private func settingsIcon(_ systemName: String, color: Color) -> some View {
        ZStack {
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .fill(color)
                .frame(width: 28, height: 28)
            Image(systemName: systemName)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(.white)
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
                settingsIcon(icon, color: iconColor)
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

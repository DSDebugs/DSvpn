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

                choiceRow("优选强度", icon: "waveform.path.ecg", iconColor: DSTheme.emerald,
                          choices: UserSettings.Strength.allCases, selection: setting(\.strength)) {
                    t(LocalizedText($0.label))
                }
                .accessibilityIdentifier("settingsStrengthPicker")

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
                        VStack(alignment: .leading, spacing: 2) {
                            Text(t("高级选项"))
                                .foregroundStyle(Color(.label))
                            Text(t("DNS、MTU、缓存与工具"))
                                .font(.caption)
                                .foregroundStyle(Color(.secondaryLabel))
                        }
                        .padding(.vertical, 1)
                    }
                }
                .accessibilityIdentifier("advancedSettingsButton")
            } header: {
                Text(t("通用"))
            }

            // Section 2: 关于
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

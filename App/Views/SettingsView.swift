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
            } header: {
                Text(t("通用"))
            }

            // Section 2: 分流规则
            Section {
                choiceRow("当前地区", icon: "map.fill", iconColor: .purple,
                          choices: RoutingRegion.allCases, selection: setting(\.routing.region)) { t($0.label) }
                    .disabled(!model.canChangeProtocol)
                    .accessibilityIdentifier("routingRegionPicker")

                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 12) {
                        settingsIcon("checkmark.shield.fill", color: DSTheme.emerald)
                        let date = model.routingLastUpdated?.formatted(.dateTime.year().month().day().locale(model.settings.language.locale))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(t("规则状态"))
                                .foregroundStyle(Color(.label))
                            Text(date.map { "\(t("已最新")) · \($0)" } ?? t("尚未下载"))
                                .foregroundStyle(Color(.secondaryLabel))
                                .font(.caption)
                                .accessibilityIdentifier("routingUpdatedAt")
                        }
                        Spacer()
                        Button {
                            model.downloadRoutingRules()
                        } label: {
                            Text(t("更新"))
                                .font(.caption.weight(.semibold))
                                .padding(.horizontal, 12)
                                .padding(.vertical, 5)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(DSTheme.sapphire)
                        .disabled(model.routingDownloading)
                        .accessibilityIdentifier("downloadRoutingRules")
                    }
                    if let update = model.routingUpdateProgress {
                        let isError = update.title.key.hasPrefix("更新失败") || update.title.key.hasPrefix("路由切换失败")
                        Text(t(update.title))
                            .font(.caption)
                            .foregroundStyle(isError ? Color.orange : Color(.secondaryLabel))
                            .padding(.top, 2)
                            .accessibilityIdentifier("routingDownloadStatus")
                        if model.routingDownloading {
                            if let fraction = update.fraction {
                                ProgressView(value: fraction).accessibilityIdentifier("routingDownloadProgress")
                            } else {
                                ProgressView().progressViewStyle(.linear).accessibilityIdentifier("routingDownloadProgress")
                            }
                        }
                    }
                }
            } header: {
                Text(t("分流规则"))
            } footer: {
                if model.routingUsesGlobalFallback {
                    Text(t("该地区规则暂不可用，分流就绪前使用全局路由。"))
                }
            }

            // Section 3: 更多
            Section {
                NavigationLink {
                    AdvancedSettingsView(model: model)
                } label: {
                    HStack(spacing: 12) {
                        settingsIcon("slider.horizontal.3", color: Color(.systemGray))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(t("高级选项"))
                                .foregroundStyle(Color(.label))
                            Text(t("DNS、MTU、节点缓存、导出与诊断"))
                                .font(.caption)
                                .foregroundStyle(Color(.secondaryLabel))
                        }
                        .padding(.vertical, 1)
                    }
                }
                .accessibilityIdentifier("advancedSettingsButton")

                HStack(spacing: 12) {
                    settingsIcon("info.circle.fill", color: Color(.systemGray2))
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
                    settingsIcon("person.fill", color: .pink)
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

private struct SettingsBackGesture: UIViewControllerRepresentable {
    let edgeOnly: Bool

    func makeUIViewController(context: Context) -> Controller { Controller() }
    func updateUIViewController(_ controller: Controller, context: Context) {
        controller.edgeOnly = edgeOnly
        controller.updateGesture()
    }

    final class Controller: UIViewController {
        var edgeOnly = false
        private weak var disabledGesture: UIGestureRecognizer?

        override func viewDidAppear(_ animated: Bool) {
            super.viewDidAppear(animated)
            updateGesture()
        }

        override func viewDidDisappear(_ animated: Bool) {
            super.viewDidDisappear(animated)
            restoreGesture()
        }

        func updateGesture() {
            guard edgeOnly else { restoreGesture(); return }
            guard let navigationController else { return }
            let edge = navigationController.interactivePopGestureRecognizer
            if let content = navigationController.view.gestureRecognizers?.first(where: {
                $0 !== edge && $0 is UIPanGestureRecognizer && String(describing: type(of: $0)).contains("Content")
            }), content.isEnabled {
                content.isEnabled = false
                disabledGesture = content
            }
        }

        private func restoreGesture() {
            disabledGesture?.isEnabled = true
            disabledGesture = nil
        }
    }
}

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
                    HStack(spacing: 12) {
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

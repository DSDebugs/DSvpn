import SwiftUI
import UIKit

struct SettingsView: View {
    var model: VPNModel
    @State private var validationError: String?

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        Form {
            // Section 1: 连接
            Section {
                choiceMenu("路由模式", choices: RoutingMode.allCases, selection: setting(\.routing.mode)) {
                    $0 == .split ? t("智能分流") : t("全局代理")
                }
                .disabled(!model.canChangeProtocol)
                .accessibilityIdentifier("routingModePicker")

                choiceMenu("连接协议", choices: UserSettings.ProtocolPreference.allCases, selection: Binding(
                    get: { model.settings.protocolPreference },
                    set: { pref in model.selectProtocolPreference(pref) }
                )) { pref in
                    pref == .auto ? t("自动推荐") : pref.label
                }
                .disabled(!model.canChangeProtocol)
                .accessibilityIdentifier("protocolPreferencePicker")

                if model.settings.activeLayers != nil {
                    choiceMenu("内层协议", choices: WARPLayerProtocol.allCases, selection: setting(\.warpLayers.inner)) { $0.kind.label }
                        .disabled(!model.canChangeProtocol)
                        .accessibilityIdentifier("innerProtocolPicker")
                    choiceMenu("外层协议", choices: WARPLayerProtocol.allCases, selection: setting(\.warpLayers.outer)) { $0.kind.label }
                        .disabled(!model.canChangeProtocol)
                        .accessibilityIdentifier("outerProtocolPicker")
                }

                Toggle(t("断流自动切换线路"), isOn: setting(\.autoFailover))
                    .tint(DSTheme.sapphire)
                    .accessibilityIdentifier("autoFailoverSwitch")
            } header: {
                Text(t("连接"))
            }

            // Section 2: 通用
            Section {
                Menu {
                    ForEach(UserSettings.Theme.allCases) { theme in
                        Button { setting(\.theme).wrappedValue = theme } label: {
                            if theme == model.settings.theme { Label(t(LocalizedText(theme.label)), systemImage: "checkmark") }
                            else { Text(t(LocalizedText(theme.label))) }
                        }
                    }
                } label: {
                    menuLabel("外观", value: t(LocalizedText(model.settings.theme.label)))
                }
                .accessibilityIdentifier("themePicker")

                Menu {
                    ForEach(AppLanguage.supported) { language in
                        Button { setting(\.language).wrappedValue = language } label: {
                            if language == model.settings.language.resolved { Label(language.resolved.nativeName, systemImage: "checkmark") }
                            else { Text(language.resolved.nativeName) }
                        }
                    }
                } label: {
                    menuLabel("语言", value: model.settings.language.resolved.nativeName)
                }
                .accessibilityIdentifier("languagePicker")
            } header: {
                Text(t("通用"))
            }

            // Section 3: 分流规则
            Section {
                choiceMenu("当前地区", choices: RoutingRegion.allCases, selection: setting(\.routing.region)) { t($0.label) }
                    .disabled(!model.canChangeProtocol)
                    .accessibilityIdentifier("routingRegionPicker")

                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 12) {
                        let date = model.routingLastUpdated?.formatted(.dateTime.year().month().day().locale(model.settings.language.locale))
                        VStack(alignment: .leading, spacing: 3) {
                            Text(t("规则状态"))
                            Text(date.map { "\(t("已最新")) · \($0)" } ?? t("尚未下载"))
                                .foregroundStyle(.secondary)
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
                            .foregroundStyle(isError ? Color.orange : Color.secondary)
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

            // Section 4: 更多 -> 高级选项二级页 + 版本与作者
            Section {
                NavigationLink {
                    AdvancedSettingsView(model: model)
                } label: {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(t("高级选项"))
                            .foregroundStyle(.primary)
                        Text(t("DNS、MTU、节点导出与连接诊断"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)
                }
                .accessibilityIdentifier("advancedSettingsButton")

                HStack {
                    Text(t("版本"))
                    Spacer()
                    Text(model.shortVersionLabel)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("versionRow")

                HStack {
                    Text(t("作者"))
                    Spacer()
                    Text(AppIdentity.author)
                        .foregroundStyle(.secondary)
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
            menuLabel(title, value: label(selection.wrappedValue))
        }
    }

    private func menuLabel(_ title: LocalizedText, value: String) -> some View {
        HStack(spacing: 12) {
            Text(t(title)).foregroundStyle(Color.primary)
            Spacer(minLength: 12)
            Text(value).lineLimit(1).fixedSize(horizontal: true, vertical: false).foregroundStyle(.secondary)
            Image(systemName: "chevron.up.chevron.down").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
        }
        .font(.body)
        .contentShape(Rectangle())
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
            if !edgeOnly {
                restoreGesture()
            } else if let gesture = navigationController?.interactiveContentPopGestureRecognizer, gesture.isEnabled {
                gesture.isEnabled = false
                disabledGesture = gesture
            }
        }

        private func restoreGesture() {
            disabledGesture?.isEnabled = true
            disabledGesture = nil
        }
    }
}

extension UserSettings.Theme {
    var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

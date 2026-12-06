import SwiftUI

struct ContentView: View {
    var model: VPNModel
    @State private var path: [Destination] = []
    @State private var showingNodePicker = false
    private enum Destination: Hashable { case settings }
    private var showSettings: Bool { !path.isEmpty }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        NavigationStack(path: $path) {
            home.navigationDestination(for: Destination.self) { _ in SettingsView(model: model) }
        }
    }

    private var home: some View {
        VStack(spacing: 0) {
            Spacer(minLength: 24)

            // Center focal area: Power Button + Status + Liquid Glass Location Pill
            VStack(spacing: 20) {
                Button {
                    if model.active { model.disconnect() } else { Task { await model.connect() } }
                } label: {
                    ConnectionPowerButton(status: model.displayedVPNStatus, diameter: 152)
                        .id(model.hasLoadedVPNStatus)
                        .opacity(model.hasLoadedVPNStatus ? 1 : 0)
                }
                .buttonStyle(.plain)
                .accessibilityElement(children: .ignore)
                .accessibilityAddTraits(.isButton)
                .accessibilityLabel(t(model.active ? "断开连接" : "连接 WARP"))
                .accessibilityValue(t(LocalizedText(model.statusLabel)))
                .accessibilityIdentifier("connectButton")
                .disabled(model.switching || model.disconnectingForOptimization || (!model.active && (model.measuring || (model.scanning && !model.cacheIsFresh))))
                .sensoryFeedback(.impact(weight: .medium), trigger: model.active)
                .sensoryFeedback(.success, trigger: model.connected)

                statusBlock
            }
            .padding(.horizontal, 24)

            Spacer(minLength: 24)

            // Bottom floating iOS 26 Liquid Glass control bar
            bottomControlBar
                .padding(.horizontal, 24)
                .padding(.bottom, 28)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(.systemGroupedBackground).ignoresSafeArea())
        .id(model.settings.language)
        .disabled(model.preparingApp || model.authorizingVPN)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarLeading) {
                HStack(spacing: 0) {
                    Text("DS")
                        .font(.system(size: 22, weight: .bold, design: .rounded))
                        .foregroundStyle(.primary)
                    Text("VPN")
                        .font(.system(size: 22, weight: .bold, design: .rounded))
                        .foregroundStyle(model.connected ? DSTheme.sapphire : Color.primary)
                }
            }
            ToolbarItem(placement: .navigationBarTrailing) {
                Button {
                    path.append(.settings)
                } label: {
                    Image(systemName: "gearshape")
                        .foregroundStyle(.primary)
                }
                .disabled(model.preparingApp || model.authorizingVPN)
                .accessibilityLabel(t("设置"))
                .accessibilityIdentifier("settingsButton")
            }
        }
        .sheet(isPresented: $showingNodePicker) {
            NodePickerSheet(model: model)
                .presentationDetents([.medium, .large])
                .presentationDragIndicator(.visible)
        }
        .alert(
            t("连接提示"),
            isPresented: Binding(
                get: { model.errorMessage != nil && !showSettings },
                set: { if !$0 { model.errorMessage = nil } }
            )
        ) {
            Button(t("好")) { model.errorMessage = nil }
        } message: {
            Text(model.errorMessage ?? "")
        }
        .sensoryFeedback(.error, trigger: model.errorMessage)
    }

    @ViewBuilder
    private var statusBlock: some View {
        VStack(spacing: 10) {
            if model.connected {
                Text(t("已安全连接"))
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(DSTheme.emerald)
                    .accessibilityIdentifier("homeConnectionStatus")

                HStack(spacing: 8) {
                    if let location = model.connectionLocation {
                        Text(verbatim: location.flag)
                        Text(verbatim: location.colo)
                            .font(.subheadline.weight(.medium).monospacedDigit())
                    } else {
                        Text(model.nodeName(model.selected))
                            .font(.subheadline.weight(.medium))
                    }
                    if let ms = model.connectionLatency {
                        Text("·")
                            .foregroundStyle(.secondary)
                        Text("\(ms) ms")
                            .font(.subheadline.weight(.semibold).monospacedDigit())
                            .foregroundStyle(DSTheme.latencyColor(ms))
                            .accessibilityIdentifier("connectionLatency")
                    }
                    Circle()
                        .fill(DSTheme.emerald)
                        .frame(width: 7, height: 7)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .glassEffect(.regular, in: .capsule)
                .accessibilityIdentifier("connectionLocation")

                if model.settings.autoFailover && model.displayAutomatic {
                    Text(t("自动守护中"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            } else if model.displayedVPNStatus == .connecting || model.displayedVPNStatus == .reasserting || model.switching {
                Text(t(LocalizedText(model.statusLabel)))
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(DSTheme.sapphire)
                    .accessibilityIdentifier("homeConnectionStatus")
                if let progressTitle = model.homeProgressTitle {
                    Text(progressTitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            } else if model.scanning {
                Text(t("正在智能优选线路…"))
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(DSTheme.sapphire)
                    .accessibilityIdentifier("homeConnectionStatus")
                Text(t(model.message))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .multilineTextAlignment(.center)
            } else {
                Text(t("点击一键连接"))
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(.primary)
                    .opacity(model.hasLoadedVPNStatus ? 1 : 0)
                    .accessibilityIdentifier("homeConnectionStatus")
                Text(t("智能优选 · 秒级连接"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .animation(.easeInOut(duration: 0.25), value: model.connected)
    }

    private var bottomControlBar: some View {
        HStack(spacing: 0) {
            Menu {
                ForEach(RoutingMode.allCases) { mode in
                    Button { model.selectRoutingMode(mode) } label: {
                        if mode == model.settings.routing.mode {
                            Label(t(mode.label), systemImage: "checkmark")
                        } else {
                            Text(t(mode.label))
                        }
                    }
                }
            } label: {
                HStack(spacing: 5) {
                    Text(model.settings.routing.mode == .split ? t("智能分流") : t("全局代理"))
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)
                    Image(systemName: "chevron.down")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.primary)
                .frame(maxWidth: .infinity, minHeight: 48)
                .contentShape(Rectangle())
            }
            .disabled(!model.canChangeProtocol)
            .accessibilityIdentifier("homeRoutingPicker")

            Divider()
                .frame(height: 22)

            Button {
                showingNodePicker = true
            } label: {
                HStack(spacing: 5) {
                    Text(nodeSummaryLabel)
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.primary)
                .frame(maxWidth: .infinity, minHeight: 48)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("nodePickerButton")
        }
        .padding(.horizontal, 8)
        .glassEffect(.regular.interactive(), in: .capsule)
        .frame(maxWidth: 340)
    }

    private var nodeSummaryLabel: String {
        if model.connected, let colo = model.connectionLocation?.colo {
            return "\(t("最优线路")) · \(colo)"
        }
        if model.displayAutomatic {
            return t("自动选线")
        }
        return model.nodeName(model.displaySelected)
    }
}

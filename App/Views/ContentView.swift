import SwiftUI

struct ContentView: View {
    var model: VPNModel
    @Environment(\.colorScheme) private var colorScheme
    @Namespace private var routingSwitchNamespace
    @State private var path: [Destination] = []
    @State private var showingNodePicker = false
    private enum Destination: Hashable { case settings }
    private var showSettings: Bool { !path.isEmpty }
    private var isDark: Bool { colorScheme == .dark }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        NavigationStack(path: $path) {
            home.navigationDestination(for: Destination.self) { _ in SettingsView(model: model) }
        }
    }

    private var home: some View {
        ZStack {
            // Base adaptive system background + subtle ambient aurora glow when connected
            Color(.systemGroupedBackground)
                .ignoresSafeArea()

            if model.connected {
                RadialGradient(
                    colors: [
                        DSTheme.emerald.opacity(isDark ? 0.20 : 0.11),
                        DSTheme.sapphire.opacity(isDark ? 0.10 : 0.06),
                        .clear
                    ],
                    center: UnitPoint(x: 0.5, y: 0.28),
                    startRadius: 20,
                    endRadius: 340
                )
                .ignoresSafeArea()
                .allowsHitTesting(false)
                .transition(.opacity)
            }

            VStack(spacing: 0) {
                Spacer(minLength: 20)

                // Center stage: Sculpted Power Button + Status + Location Badge
                VStack(spacing: 18) {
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

                // Anchored Bottom Dock Panel (Option 3: Zero popup menu, inline pill switch + node picker row)
                bottomDockCard
                    .padding(.horizontal, 20)
                    .padding(.bottom, 26)
            }
        }
        .animation(.easeInOut(duration: 0.35), value: model.connected)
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
                .fixedSize()
            }
            .sharedBackgroundVisibility(.hidden)

            ToolbarItem(placement: .navigationBarTrailing) {
                Button {
                    path.append(.settings)
                } label: {
                    Image(systemName: "gearshape")
                        .foregroundStyle(.primary)
                }
                .tint(.primary)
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
                    .foregroundStyle(isDark ? DSTheme.cyan : DSTheme.emerald)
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
                .background(
                    Capsule()
                        .fill(isDark ? DSTheme.cyan.opacity(0.14) : Color(.secondarySystemGroupedBackground))
                )
                .overlay(
                    Capsule()
                        .strokeBorder(
                            isDark ? DSTheme.cyan.opacity(0.28) : Color.black.opacity(0.06),
                            lineWidth: 1
                        )
                )
                .shadow(color: Color.black.opacity(isDark ? 0 : 0.05), radius: 8, y: 3)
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
    }

    private var bottomDockCard: some View {
        VStack(spacing: 0) {
            // Row 1: 路由模式 + 内嵌一键滑块 [ 智能分流 | 全局 ]
            HStack(spacing: 12) {
                Text(t("路由模式"))
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.primary)

                Spacer()

                inlineRoutingToggle
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 13)

            Divider()
                .padding(.horizontal, 18)

            // Row 2: 当前线路 + 跳转半屏选线
            Button {
                showingNodePicker = true
            } label: {
                HStack(spacing: 10) {
                    Text(t("当前线路"))
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.primary)

                    Spacer()

                    HStack(spacing: 6) {
                        Text(nodeSummaryLabel)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
                .padding(.horizontal, 18)
                .padding(.vertical, 15)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("nodePickerButton")
        }
        .background(
            RoundedRectangle(cornerRadius: 24, style: .continuous)
                .fill(Color(.secondarySystemGroupedBackground))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 24, style: .continuous)
                .strokeBorder(
                    isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.05),
                    lineWidth: 1
                )
        )
        .shadow(color: Color.black.opacity(isDark ? 0.30 : 0.06), radius: 16, y: 6)
        .frame(maxWidth: 420)
    }

    private var inlineRoutingToggle: some View {
        HStack(spacing: 2) {
            routingSegment(mode: .split, title: t("智能分流"))
            routingSegment(mode: .global, title: t("全局"))
        }
        .padding(3)
        .background(
            Capsule()
                .fill(isDark ? Color.white.opacity(0.08) : Color(.tertiarySystemFill))
        )
        .disabled(!model.canChangeProtocol)
        .opacity(model.canChangeProtocol ? 1 : 0.55)
        .accessibilityIdentifier("homeRoutingPicker")
    }

    private func routingSegment(mode: RoutingMode, title: String) -> some View {
        let selected = model.settings.routing.mode == mode
        return Button {
            guard model.settings.routing.mode != mode else { return }
            withAnimation(.snappy(duration: 0.25)) {
                model.selectRoutingMode(mode)
            }
        } label: {
            Text(title)
                .font(.caption.weight(selected ? .semibold : .medium))
                .foregroundStyle(selected ? Color.primary : Color.secondary)
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background {
                    if selected {
                        Capsule()
                            .fill(isDark ? Color.white.opacity(0.18) : Color.white)
                            .shadow(color: Color.black.opacity(isDark ? 0 : 0.08), radius: 3, y: 1)
                            .matchedGeometryEffect(id: "routingSelectionPill", in: routingSwitchNamespace)
                    }
                }
        }
        .buttonStyle(.plain)
        .sensoryFeedback(.selection, trigger: model.settings.routing.mode)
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

import SwiftUI
import UIKit

struct ContentView: View {
    var model: VPNModel
    @Environment(\.colorScheme) private var colorScheme
    @Namespace private var routingSwitchNamespace
    @Namespace private var protocolSwitchNamespace
    @State private var path: [Destination] = []
    @State private var showingNodePicker = false
    @State private var confirmingResetIdentity = false
    @State private var copiedIP = false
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
            Color(.systemGroupedBackground)
                .ignoresSafeArea()

            // Subtle ambient top aura
            RadialGradient(
                colors: model.connected
                    ? [
                        DSTheme.emerald.opacity(isDark ? 0.20 : 0.10),
                        DSTheme.cyan.opacity(isDark ? 0.08 : 0.04),
                        .clear
                    ]
                    : [
                        DSTheme.sapphire.opacity(isDark ? 0.14 : 0.07),
                        .clear
                    ],
                center: UnitPoint(x: 0.35, y: 0.18),
                startRadius: 20,
                endRadius: 340
            )
            .ignoresSafeArea()
            .allowsHitTesting(false)

            ScrollView {
                VStack(spacing: 14) {
                    // Card 1: Unified Bento Hero Core Card (Power Ring + Exit Info + Progress + 3-Col Telemetry)
                    heroCoreCard

                    // Card 2: Full-Width Unified Protocol Segmented Track Card
                    protocolBentoCard

                    // Card 3: Full-Width Current Node Card
                    currentNodeCard

                    // Card 4: 2-Column Equal-Height Bento Cards (Routing Mode + Auto Failover)
                    HStack(spacing: 12) {
                        routingModeBentoCard
                        autoFailoverBentoCard
                    }

                    // Card 5: 2-Column Equal-Height Bento Cards (Network Status + Node Cache)
                    HStack(spacing: 12) {
                        trafficStatsBentoCard
                        nodeCacheBentoCard
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
                .padding(.bottom, 24)
            }
            .scrollBounceBehavior(.basedOnSize)
        }
        .animation(.easeInOut(duration: 0.28), value: model.connected)
        .animation(.easeInOut(duration: 0.25), value: model.showsPreparationDetail)
        .id(model.settings.language)
        .disabled(model.preparingApp || model.authorizingVPN)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarLeading) {
                HStack(spacing: 8) {
                    HStack(spacing: 0) {
                        Text("DS")
                            .font(.system(size: 21, weight: .bold, design: .rounded))
                            .foregroundStyle(.primary)
                        Text("VPN")
                            .font(.system(size: 21, weight: .bold, design: .rounded))
                            .foregroundStyle(model.connected ? DSTheme.emerald : DSTheme.sapphire)
                    }
                    .fixedSize()

                    headerStatusPill
                }
                .fixedSize()
            }
            .sharedBackgroundVisibility(.hidden)

            ToolbarItemGroup(placement: .navigationBarTrailing) {
                Button {
                    confirmingResetIdentity = true
                } label: {
                    Image(systemName: "arrow.counterclockwise")
                        .font(.system(size: 15, weight: .medium))
                        .foregroundStyle(.primary)
                }
                .tint(.primary)
                .disabled(model.preparingApp || model.authorizingVPN || model.switching || model.measuring)
                .accessibilityLabel(t("重置设备身份"))
                .accessibilityIdentifier("resetIdentityButton")

                Button {
                    path.append(.settings)
                } label: {
                    Image(systemName: "gearshape")
                        .font(.system(size: 16, weight: .medium))
                        .foregroundStyle(.primary)
                }
                .tint(.primary)
                .disabled(model.preparingApp || model.authorizingVPN)
                .accessibilityLabel(t("设置"))
                .accessibilityIdentifier("settingsButton")
            }
        }
        .fullScreenCover(isPresented: $showingNodePicker) {
            NodePickerSheet(model: model)
        }
        .alert(
            t("重置设备身份？"),
            isPresented: $confirmingResetIdentity
        ) {
            Button(t("取消"), role: .cancel) {}
            Button(t("重置设备身份"), role: .destructive) {
                model.resetIdentity()
            }
        } message: {
            Text(t("将清除当前 WARP 注册身份与节点缓存，重新注册后即可获取全新身份。"))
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

    // MARK: - Header Status / Timer Pill

    @ViewBuilder
    private var headerStatusPill: some View {
        if model.connected, let connectedAt = model.connectedAt {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                HStack(spacing: 5) {
                    Circle()
                        .fill(.white)
                        .frame(width: 6, height: 6)
                    Text(Self.formatDuration(max(0, context.date.timeIntervalSince(connectedAt))))
                        .font(.caption.weight(.semibold).monospacedDigit())
                        .foregroundStyle(.white)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(Capsule().fill(DSTheme.emerald))
            }
        } else if model.displayedVPNStatus == .connecting || model.displayedVPNStatus == .reasserting || model.switching || model.scanning {
            Text(t(model.scanning ? "优选中" : LocalizedText(model.statusLabel)))
                .font(.caption2.weight(.semibold))
                .foregroundStyle(DSTheme.sapphire)
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(Capsule().fill(DSTheme.sapphire.opacity(isDark ? 0.22 : 0.12)))
        } else {
            Text(t("未连接"))
                .font(.caption2.weight(.medium))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(Capsule().fill(Color(.tertiarySystemFill)))
        }
    }

    // MARK: - Card 1: Unified Bento Hero Core Card

    private var heroCoreCard: some View {
        let displayLatency: Int? = model.connected
            ? model.connectionLatency
            : model.latency(for: model.displayAutomatic ? model.automaticEndpoint : model.displaySelected)

        return VStack(spacing: 14) {
            HStack(alignment: .center, spacing: 16) {
                // Left: Refined Porcelain / Emerald Glass Power Button + clear caption underneath
                Button {
                    if model.active { model.disconnect() } else { Task { await model.connect() } }
                } label: {
                    VStack(spacing: 6) {
                        ConnectionPowerButton(status: model.displayedVPNStatus, diameter: 86)
                            .id(model.hasLoadedVPNStatus)
                            .opacity(model.hasLoadedVPNStatus ? 1 : 0)

                        Text(powerActionCaption)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(model.connected ? DSTheme.emerald : (model.active || model.scanning ? DSTheme.sapphire : Color(.secondaryLabel)))
                    }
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

                // Right: Status & Exit Info Stack
                VStack(alignment: .leading, spacing: 8) {
                    if model.connected {
                        HStack(spacing: 6) {
                            Text(t("已安全连接"))
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(DSTheme.emerald)
                                .accessibilityIdentifier("homeConnectionStatus")
                            Text(model.selected.kind.label)
                                .font(.system(size: 10, weight: .bold))
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(Color(.tertiarySystemFill)))
                        }

                        if let location = model.connectionLocation {
                            HStack(spacing: 6) {
                                Image(systemName: "globe")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(DSTheme.sapphire)
                                Text(location.regionTitle(in: model.settings.language))
                                    .font(.headline.weight(.bold))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                    .minimumScaleFactor(0.8)
                            }
                            .accessibilityIdentifier("connectionLocation")

                            if let ip = location.ip {
                                Button {
                                    UIPasteboard.general.string = ip
                                    copiedIP = true
                                    Task {
                                        try? await Task.sleep(for: .seconds(1.5))
                                        copiedIP = false
                                    }
                                } label: {
                                    HStack(spacing: 5) {
                                        Text(verbatim: copiedIP ? t("已复制出口 IP") : ip)
                                            .font(.caption.weight(.medium).monospacedDigit())
                                            .foregroundStyle(copiedIP ? DSTheme.emerald : Color(.secondaryLabel))
                                            .lineLimit(1)
                                        Image(systemName: copiedIP ? "checkmark.circle.fill" : "doc.on.doc")
                                            .font(.caption2)
                                            .foregroundStyle(copiedIP ? DSTheme.emerald : Color(.secondaryLabel))
                                    }
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .background(
                                        Capsule()
                                            .fill(copiedIP
                                                  ? DSTheme.emerald.opacity(isDark ? 0.22 : 0.12)
                                                  : Color(.tertiarySystemFill))
                                    )
                                }
                                .buttonStyle(.plain)
                            }
                        } else {
                            Text(model.nodeName(model.selected))
                                .font(.headline.weight(.bold))
                                .foregroundStyle(.primary)
                                .accessibilityIdentifier("connectionLocation")
                        }
                    } else if model.displayedVPNStatus == .connecting || model.displayedVPNStatus == .reasserting || model.switching {
                        Text(t(LocalizedText(model.statusLabel)))
                            .font(.headline.weight(.bold))
                            .foregroundStyle(DSTheme.sapphire)
                            .accessibilityIdentifier("homeConnectionStatus")
                        Text(model.homeProgressTitle ?? t("正在建立加密隧道…"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    } else if model.scanning {
                        Text(t("正在智能优选线路"))
                            .font(.headline.weight(.bold))
                            .foregroundStyle(DSTheme.sapphire)
                            .accessibilityIdentifier("homeConnectionStatus")
                        Text(t(model.message))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    } else {
                        Text(t("保护未开启"))
                            .font(.headline.weight(.bold))
                            .foregroundStyle(.primary)
                            .accessibilityIdentifier("homeConnectionStatus")
                        Text(t("点击左侧开关开始加密"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)

                        Text(
                            model.endpoints.isEmpty
                                ? t("点击连接自动优选线路")
                                : "\(model.endpoints.count) \(t("条优选线路就绪"))"
                        )
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(model.endpoints.isEmpty ? Color(.secondaryLabel) : DSTheme.sapphire)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(
                            Capsule()
                                .fill(model.endpoints.isEmpty
                                      ? Color(.tertiarySystemFill)
                                      : DSTheme.sapphire.opacity(isDark ? 0.20 : 0.10))
                        )
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            // Expandable 4-stage Preparation Progress Bar (only when optimizing / paused / failed)
            if model.showsPreparationDetail && !model.connected {
                Divider()
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 8) {
                        Text(model.progress.localizedDisplayTitle(in: model.settings.language))
                            .font(.caption.weight(.semibold).monospacedDigit())
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                        Spacer(minLength: 6)
                        if model.scanning {
                            Button {
                                model.pausePreparation()
                            } label: {
                                Text(t("暂停"))
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(DSTheme.sapphire)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 4)
                                    .background(Capsule().fill(DSTheme.sapphire.opacity(isDark ? 0.22 : 0.12)))
                            }
                            .buttonStyle(.plain)
                        } else {
                            Button {
                                model.resumePreparation()
                            } label: {
                                Text(t(model.progress.stage == .failed ? "重试" : "继续"))
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.white)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 4)
                                    .background(Capsule().fill(DSTheme.sapphire))
                            }
                            .buttonStyle(.plain)
                        }
                    }

                    PreparationStepTrack(
                        fraction: max(0.05, min(1.0, model.progress.fraction)),
                        stage: model.progress.stage,
                        language: model.settings.language,
                        isDark: isDark
                    )
                }
            }

            Divider()

            // Lower 3-Column Live Telemetry Strip
            HStack(spacing: 0) {
                telemetryCell(
                    icon: "bolt.fill",
                    iconColor: displayLatency.map { $0 > 0 ? DSTheme.latencyColor($0) : .secondary } ?? .secondary,
                    title: t(model.connected ? "延迟" : "最优延迟"),
                    value: displayLatency.map { $0 > 0 ? "\($0) ms" : "--" } ?? "--",
                    valueColor: displayLatency.map { $0 > 0 ? DSTheme.latencyColor($0) : Color(.secondaryLabel) } ?? Color(.secondaryLabel)
                )
                .accessibilityIdentifier("connectionLatency")

                Divider().frame(height: 28)

                telemetryCell(
                    icon: "calendar.badge.clock",
                    iconColor: DSTheme.sapphire,
                    title: t("今日流量"),
                    value: model.settings.trafficStatsEnabled ? VPNModel.formatTraffic(model.todayTrafficBytes) : "--",
                    valueColor: model.settings.trafficStatsEnabled ? .primary : Color(.secondaryLabel)
                )

                Divider().frame(height: 28)

                todayUpDownTelemetryCell
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 16)
        .background(cardSurface(cornerRadius: 24))
    }

    private var powerActionCaption: String {
        if model.connected { return t("点击断开") }
        if model.displayedVPNStatus == .connecting || model.displayedVPNStatus == .reasserting || model.switching {
            return t("连接中…")
        }
        if model.scanning { return t("优选中…") }
        return t("点击连接")
    }

    private func telemetryCell(icon: String, iconColor: Color, title: String, value: String, valueColor: Color) -> some View {
        VStack(spacing: 4) {
            HStack(spacing: 3) {
                Image(systemName: icon)
                    .font(.system(size: 9, weight: .bold))
                    .foregroundStyle(iconColor)
                Text(title)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.secondary)
            }
            Text(value)
                .font(.subheadline.weight(.semibold).monospacedDigit())
                .foregroundStyle(valueColor)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity)
    }

    // MARK: - Card 2: Full-Width Current Node Card

    private var currentNodeCard: some View {
        let activeEndpoint = model.displayAutomatic ? model.automaticEndpoint : model.displaySelected
        let knownLoc = model.location(for: activeEndpoint)
        let latency = model.connected && model.displaySelected == activeEndpoint
            ? model.connectionLatency
            : model.latency(for: activeEndpoint)

        return Button {
            showingNodePicker = true
        } label: {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text(t("当前线路"))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Spacer()
                    if model.displayAutomatic {
                        Text(t("自动优选"))
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(DSTheme.sapphire)
                    }
                }

                HStack(spacing: 12) {
                    ZStack {
                        Circle()
                            .fill(DSTheme.sapphire.opacity(isDark ? 0.18 : 0.12))
                            .frame(width: 38, height: 38)
                        Image(systemName: "globe")
                            .font(.body.weight(.medium))
                            .foregroundStyle(DSTheme.sapphire)
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            Text(
                                model.endpoints.isEmpty
                                    ? t("暂无可用线路")
                                    : model.nodeName(activeEndpoint)
                            )
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)

                            if let loc = knownLoc {
                                Text(loc.regionTitle(in: model.settings.language))
                                    .font(.caption2.weight(.medium))
                                    .foregroundStyle(DSTheme.sapphire)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(Capsule().fill(DSTheme.sapphire.opacity(isDark ? 0.20 : 0.12)))
                                    .lineLimit(1)
                            }
                        }

                        if model.endpoints.isEmpty {
                            Text(t("点击查看或刷新节点"))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        } else if let ip = knownLoc?.ip, !ip.isEmpty {
                            Text(verbatim: ip)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        } else {
                            Text(t("连接后获取 IP"))
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                                .lineLimit(1)
                        }
                    }

                    Spacer(minLength: 6)

                    if let latency, latency > 0 {
                        let color = DSTheme.latencyColor(latency)
                        Text("\(latency) ms")
                            .font(.caption.weight(.semibold).monospacedDigit())
                            .foregroundStyle(color)
                            .padding(.horizontal, 9)
                            .padding(.vertical, 4)
                            .background(Capsule().fill(color.opacity(isDark ? 0.20 : 0.12)))
                    }

                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.tertiary)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .contentShape(Rectangle())
            .background(cardSurface(cornerRadius: 20))
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("nodePickerButton")
    }

    // MARK: - Card 3A: Routing Mode Bento Card

    private var routingModeBentoCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                ZStack {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(DSTheme.sapphire)
                        .frame(width: 28, height: 28)
                    Image(systemName: "arrow.triangle.branch")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(.white)
                }
                Text(t("路由模式"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
            }

            HStack(spacing: 2) {
                routingSegment(mode: .split, title: t("分流"))
                routingSegment(mode: .global, title: t("全局"))
            }
            .padding(3)
            .background(
                Capsule()
                    .fill(isDark ? Color.white.opacity(0.08) : Color(.tertiarySystemFill))
            )
            .accessibilityIdentifier("routingModeButton")

            Text(t(model.settings.routing.mode == .split ? "国内直连 · 海外加速" : "全流量加密转发"))
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(14)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .background(cardSurface(cornerRadius: 20))
    }

    private func routingSegment(mode: RoutingMode, title: String) -> some View {
        let isSelected = model.settings.routing.mode == mode
        return Button {
            guard !isSelected else { return }
            withAnimation(.spring(response: 0.26, dampingFraction: 0.84)) {
                model.selectRoutingMode(mode)
            }
        } label: {
            Text(title)
                .font(.caption2.weight(isSelected ? .semibold : .medium))
                .foregroundStyle(isSelected ? (isDark ? .white : .primary) : .secondary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
                .background {
                    if isSelected {
                        Capsule()
                            .fill(isDark ? DSTheme.sapphire : Color(.systemBackground))
                            .shadow(color: Color.black.opacity(isDark ? 0.20 : 0.10), radius: 3, y: 1)
                            .matchedGeometryEffect(id: "routingActivePill", in: routingSwitchNamespace)
                    }
                }
        }
        .buttonStyle(.plain)
        .sensoryFeedback(.selection, trigger: model.settings.routing.mode)
    }

    // MARK: - Card 3B: Auto Failover Bento Card

    private var autoFailoverBentoCard: some View {
        let binding = Binding<Bool>(
            get: { model.settings.autoFailover },
            set: { enabled in
                var value = model.settings
                value.autoFailover = enabled
                try? model.applySettings(value)
            }
        )
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                ZStack {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(model.settings.autoFailover ? DSTheme.emerald : Color(.systemGray3))
                        .frame(width: 28, height: 28)
                    Image(systemName: "checkmark.shield.fill")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(.white)
                }
                Spacer()
                Toggle("", isOn: binding)
                    .labelsHidden()
                    .tint(DSTheme.emerald)
                    .accessibilityIdentifier("autoFailoverSwitch")
            }

            Text(t("断流自切"))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.primary)

            Text(t(model.settings.autoFailover ? "已开启 · 自动护航" : "已关闭 · 固定线路"))
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(14)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .background(cardSurface(cornerRadius: 20))
    }

    // MARK: - Card 4: Unified Protocol Segmented Track Card

    private var protocolBentoCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(t("连接协议"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Spacer()
                Text(protocolTraitText(model.settings.protocolPreference))
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Capsule().fill(Color(.tertiarySystemFill)))
            }

            HStack(spacing: 2) {
                ForEach(UserSettings.ProtocolPreference.allCases) { pref in
                    let isSelected = model.settings.protocolPreference == pref
                    Button {
                        guard !isSelected, model.canChangeProtocol else { return }
                        withAnimation(.spring(response: 0.26, dampingFraction: 0.84)) {
                            model.selectProtocolPreference(pref)
                        }
                    } label: {
                        Text(protocolShortLabel(pref))
                            .font(.caption.weight(isSelected ? .semibold : .medium))
                            .foregroundStyle(isSelected ? .white : .secondary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 7)
                            .background {
                                if isSelected {
                                    Capsule()
                                        .fill(DSTheme.sapphire)
                                        .shadow(color: DSTheme.sapphire.opacity(0.28), radius: 4, y: 1)
                                        .matchedGeometryEffect(id: "protocolActivePill", in: protocolSwitchNamespace)
                                }
                            }
                    }
                    .buttonStyle(.plain)
                    .disabled(!model.canChangeProtocol)
                }
            }
            .padding(3)
            .background(
                Capsule()
                    .fill(isDark ? Color.white.opacity(0.08) : Color(.tertiarySystemFill))
            )
            .opacity(model.canChangeProtocol ? 1.0 : 0.65)
            .accessibilityIdentifier("protocolPreferencePicker")

        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .background(cardSurface(cornerRadius: 20))
    }

    private var todayUpDownTelemetryCell: some View {
        VStack(spacing: 4) {
            HStack(spacing: 3) {
                Image(systemName: "arrow.up.arrow.down")
                    .font(.system(size: 9, weight: .bold))
                    .foregroundStyle(DSTheme.emerald)
                Text(t("上传 / 下载"))
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            if model.settings.trafficStatsEnabled {
                HStack(spacing: 6) {
                    HStack(spacing: 2) {
                        Text("↑")
                            .foregroundStyle(DSTheme.emerald)
                        Text(VPNModel.formatCompactTraffic(model.todayTxBytes))
                            .foregroundStyle(.primary)
                    }
                    HStack(spacing: 2) {
                        Text("↓")
                            .foregroundStyle(DSTheme.sapphire)
                        Text(VPNModel.formatCompactTraffic(model.todayRxBytes))
                            .foregroundStyle(.primary)
                    }
                }
                .font(.footnote.weight(.semibold).monospacedDigit())
                .lineLimit(1)
                .minimumScaleFactor(0.75)
            } else {
                Text("--")
                    .font(.subheadline.weight(.semibold).monospacedDigit())
                    .foregroundStyle(Color(.secondaryLabel))
            }
        }
        .frame(maxWidth: .infinity)
    }

    private var trafficStatsBentoCard: some View {
        let summary = model.configuredTrafficSummary
        let periodLabel = t(LocalizedText(model.settings.trafficDisplayPeriod.label))
        let enabled = model.settings.trafficStatsEnabled

        return NavigationLink {
            TrafficStatsView(model: model)
        } label: {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(DSTheme.sapphire)
                            .frame(width: 28, height: 28)
                        Image(systemName: "chart.bar.fill")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(.white)
                    }
                    Text(t("流量统计"))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Color(.tertiaryLabel))
                }

                Spacer(minLength: 0)

                if enabled {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(VPNModel.formatTraffic(summary.totalBytes))
                            .font(.subheadline.weight(.bold).monospacedDigit())
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                        Text(periodLabel)
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(
                                Capsule().fill(isDark ? Color.white.opacity(0.08) : Color(.systemGray5))
                            )
                            .lineLimit(1)
                    }

                    TrafficRatioBar(
                        downloadRatio: summary.downloadRatio,
                        hasData: summary.totalBytes > 0,
                        height: 4,
                        isDark: isDark
                    )

                    Text("↓ \(VPNModel.formatTraffic(summary.rxBytes)) · ↑ \(VPNModel.formatTraffic(summary.txBytes))")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                } else {
                    Text(t("已暂停统计"))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Text(t("点击查看或开启"))
                        .font(.caption2)
                        .foregroundStyle(Color(.tertiaryLabel))
                        .lineLimit(1)
                }
            }
            .frame(maxWidth: .infinity, minHeight: 112, alignment: .leading)
            .padding(14)
            .background(cardSurface(cornerRadius: 20))
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("trafficStatsCard")
    }

    private var nodeCacheBentoCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                ZStack {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(Color.purple)
                        .frame(width: 28, height: 28)
                    Image(systemName: "clock.arrow.trianglehead.counterclockwise.rotate.90")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(.white)
                }
                Text(t("节点缓存"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                Spacer(minLength: 4)
                Button {
                    model.refreshFromHomeCard()
                } label: {
                    Text(t(model.scanning || model.measuring ? "刷新中" : "刷新"))
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(DSTheme.sapphire)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Capsule().fill(DSTheme.sapphire.opacity(isDark ? 0.22 : 0.12)))
                }
                .buttonStyle(.plain)
                .disabled(model.scanning || model.measuring || model.switching)
            }

            Spacer(minLength: 0)

            Text("\(model.endpoints.count) \(t("条可用节点"))")
                .font(.subheadline.weight(.semibold).monospacedDigit())
                .foregroundStyle(.primary)
                .lineLimit(1)

            Text(t(LocalizedText(model.cacheExpiryShortText)))
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, minHeight: 112, alignment: .leading)
        .padding(14)
        .background(cardSurface(cornerRadius: 20))
    }

    private func protocolShortLabel(_ pref: UserSettings.ProtocolPreference) -> String {
        switch pref {
        case .auto: return t("自动")
        case .awg: return "AWG"
        case .wg: return "WG"
        }
    }

    private func protocolTraitText(_ pref: UserSettings.ProtocolPreference) -> String {
        switch pref {
        case .auto: return t("双协议择优")
        case .awg: return t("抗干扰混淆")
        case .wg: return t("标准轻量")
        }
    }

    private func cardSurface(cornerRadius: CGFloat) -> some View {
        RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
            .fill(isDark ? Color(white: 0.11).opacity(0.94) : Color(.secondarySystemGroupedBackground))
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(
                        isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.05),
                        lineWidth: 1
                    )
            )
            .shadow(color: Color.black.opacity(isDark ? 0.24 : 0.05), radius: 12, y: 4)
    }

    private static func formatDuration(_ seconds: TimeInterval) -> String {
        let total = Int(seconds)
        let h = total / 3600
        let m = (total % 3600) / 60
        let s = total % 60
        return String(format: "%02d:%02d:%02d", h, m, s)
    }
}

// MARK: - Stepped Preparation Progress Track

private struct PreparationStepTrack: View {
    let fraction: Double
    let stage: PreparationProgress.Stage
    let language: AppLanguage
    let isDark: Bool

    private var activeMilestoneIndex: Int {
        switch stage {
        case .checking, .credentials, .registering, .enrolling, .validating:
            return 0
        case .registered, .candidates, .screening:
            return 1
        case .retesting, .ranking, .saving, .finalizing:
            return 2
        case .ready:
            return 3
        case .paused, .failed:
            if fraction >= 0.95 { return 3 }
            if fraction >= 0.65 { return 2 }
            if fraction >= 0.25 { return 1 }
            return 0
        }
    }

    private let labels: [LocalizedText] = ["注册", "筛选", "测速", "就绪"]

    var body: some View {
        VStack(spacing: 5) {
            GeometryReader { geo in
                let width = max(1, geo.size.width)
                let fillWidth = max(12, width * CGFloat(fraction))
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(isDark ? Color.white.opacity(0.10) : Color(.tertiarySystemFill))
                        .frame(height: 5)

                    Capsule()
                        .fill(
                            LinearGradient(
                                colors: [DSTheme.sapphire, DSTheme.cyan],
                                startPoint: .leading,
                                endPoint: .trailing
                            )
                        )
                        .frame(width: fillWidth, height: 5)
                        .animation(.easeInOut(duration: 0.28), value: fraction)

                    HStack {
                        ForEach(0..<4, id: \.self) { idx in
                            let reached = idx <= activeMilestoneIndex
                            Circle()
                                .fill(reached ? DSTheme.sapphire : (isDark ? Color(white: 0.28) : Color(.systemGray4)))
                                .frame(width: 8, height: 8)
                                .overlay(
                                    Circle()
                                        .stroke(isDark ? Color(white: 0.11) : Color(.secondarySystemGroupedBackground), lineWidth: 1.5)
                                )
                            if idx < 3 { Spacer() }
                        }
                    }
                }
            }
            .frame(height: 9)

            HStack {
                ForEach(0..<4, id: \.self) { idx in
                    let isCurrent = idx == activeMilestoneIndex
                    Text(labels[idx].localized(in: language))
                        .font(.system(size: 10, weight: isCurrent ? .semibold : .regular))
                        .foregroundStyle(isCurrent ? DSTheme.sapphire : .secondary)
                    if idx < 3 { Spacer() }
                }
            }
        }
    }
}

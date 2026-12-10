import SwiftUI
import UIKit

struct ContentView: View {
    var model: VPNModel
    @Environment(\.colorScheme) var colorScheme
    @Namespace var routingSwitchNamespace
    @Namespace var protocolSwitchNamespace
    @Namespace var privacySwitchNamespace
    @State var path: [Destination] = []
    @State var showingNodePicker = false
    private enum HomeAlert {
        case resetIdentity
        case privacyHelp
        case error(String)
    }

    @State private var activeHomeAlert: HomeAlert?
    @State private var copiedIP = false
    enum Destination: Hashable { case settings }
    private var showSettings: Bool { !path.isEmpty }

    private var effectiveHomeAlert: HomeAlert? {
        if let activeHomeAlert { return activeHomeAlert }
        if let err = model.errorMessage, !showSettings { return .error(err) }
        return nil
    }

    private var homeAlertTitle: String {
        switch effectiveHomeAlert {
        case .resetIdentity: return t("重置设备身份？")
        case .privacyHelp: return t("隐私保护说明")
        case .error: return t("连接提示")
        case nil: return ""
        }
    }

    private var homeAlertMessage: String {
        switch effectiveHomeAlert {
        case .resetIdentity:
            return t("将清除当前 WARP 注册身份与节点缓存，重新注册后即可获取全新身份。")
        case .privacyHelp:
            return t("• 关闭：仅使用普通网址解析，适合公司或校园内网排查故障时临时使用。\n\n• 标准（推荐）：全程加密网址解析，隐藏访问记录，避免服务商与运营商窥探，不影响网速和局域网设备。\n\n• 强力：在标准保护基础上开启断线锁网，VPN 意外中断时自动阻断流量防偷跑，但可能影响隔空投送、投屏或局域网设备访问。")
        case .error(let msg):
            return msg
        case nil:
            return ""
        }
    }
    var isDark: Bool { colorScheme == .dark }

    func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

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

                    if model.needsInitialSplitRuleSync {
                        HStack(spacing: 10) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text(t(model.updatingSplitRules ? "正在同步分流规则…" : "分流规则尚未下载，外网暂将直连"))
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.primary)
                            Spacer(minLength: 8)
                            if !model.updatingSplitRules {
                                Button(t("立即同步")) {
                                    Task { _ = await model.refreshAllSplitRules(onlyDue: false) }
                                }
                                .font(.caption.weight(.semibold))
                                .buttonStyle(.borderedProminent)
                                .controlSize(.mini)
                                .tint(DSTheme.sapphire)
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                        .background(
                            RoundedRectangle(cornerRadius: 16, style: .continuous)
                                .fill(Color.orange.opacity(colorScheme == .dark ? 0.18 : 0.12))
                        )
                    }

                    // Card 2: Full-Width Current Node Card
                    currentNodeCard

                    // Card 3: Full-Width Unified Protocol Segmented Track Card
                    protocolBentoCard

                    // Card 4: 2-Column Equal-Height Bento Cards (Routing Mode + Auto Failover)
                    HStack(spacing: 12) {
                        routingModeBentoCard
                        autoFailoverBentoCard
                    }
                    .fixedSize(horizontal: false, vertical: true)

                    // Card 5: 2-Column Equal-Height Bento Cards (Network Status + Node Cache)
                    HStack(spacing: 12) {
                        trafficStatsBentoCard
                        nodeCacheBentoCard
                    }
                    .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
                .padding(.bottom, 24)
            }
            .scrollBounceBehavior(.basedOnSize)
            .scrollIndicators(.hidden)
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
                if model.settings.accountMode != .personal {
                    Button {
                        activeHomeAlert = .resetIdentity
                    } label: {
                        Image(systemName: "arrow.counterclockwise")
                            .font(.system(size: 15, weight: .medium))
                            .foregroundStyle(.primary)
                    }
                    .tint(.primary)
                    .disabled(model.preparingApp || model.authorizingVPN || model.switching || model.measuring)
                    .accessibilityLabel(t("重置设备身份"))
                    .accessibilityIdentifier("resetIdentityButton")
                }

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
            homeAlertTitle,
            isPresented: Binding(
                get: { effectiveHomeAlert != nil },
                set: { presented in
                    if !presented {
                        if activeHomeAlert != nil { activeHomeAlert = nil }
                        else { model.errorMessage = nil }
                    }
                }
            )
        ) {
            switch effectiveHomeAlert {
            case .resetIdentity:
                Button(t("取消"), role: .cancel) { activeHomeAlert = nil }
                Button(t("重置设备身份"), role: .destructive) {
                    activeHomeAlert = nil
                    model.resetIdentity()
                }
            case .privacyHelp:
                Button(t("知道了"), role: .cancel) { activeHomeAlert = nil }
            case .error:
                Button(t("好")) { model.errorMessage = nil }
            case nil:
                EmptyView()
            }
        } message: {
            Text(homeAlertMessage)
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
                    UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                    if model.active { model.disconnect() } else { Task { await model.connect() } }
                } label: {
                    VStack(spacing: 6) {
                        ConnectionPowerButton(status: model.displayedVPNStatus, diameter: 86)
                            .background(
                                Circle()
                                    .fill(
                                        RadialGradient(
                                            colors: [
                                                (model.connected ? DSTheme.emerald : DSTheme.sapphire).opacity(isDark ? 0.24 : 0.12),
                                                .clear
                                            ],
                                            center: .center,
                                            startRadius: 16,
                                            endRadius: 56
                                        )
                                    )
                                    .frame(width: 112, height: 112)
                                    .allowsHitTesting(false)
                            )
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
                .sensoryFeedback(.success, trigger: model.connectSuccessFeedbackCount)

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
                    } else if model.scanning || model.showsPreparationDetail {
                        Text(t(model.scanning ? "正在智能优选线路" : (model.progress.stage == .failed ? "优选已中断" : "优选已暂停")))
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(model.progress.stage == .failed ? .orange : DSTheme.sapphire)
                            .lineLimit(1)
                            .accessibilityIdentifier("homeConnectionStatus")
                        Text(t(model.message))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)

                        HStack(spacing: 6) {
                            Text(model.progress.localizedDisplayTitle(in: model.settings.language))
                                .font(.caption2.weight(.semibold).monospacedDigit())
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                                .minimumScaleFactor(0.8)
                            Spacer(minLength: 4)
                            if model.scanning {
                                Button {
                                    model.pausePreparation()
                                } label: {
                                    Text(t("暂停"))
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(DSTheme.sapphire)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(
                                            Capsule()
                                                .fill(DSTheme.sapphire.opacity(isDark ? 0.20 : 0.12))
                                                .overlay(
                                                    Capsule().strokeBorder(DSTheme.sapphire.opacity(isDark ? 0.40 : 0.22), lineWidth: 0.75)
                                                )
                                        )
                                }
                                .buttonStyle(.plain)
                            } else {
                                Button {
                                    model.resumePreparation()
                                } label: {
                                    Text(t(model.progress.stage == .failed ? "重试" : "继续"))
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(.white)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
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
                    } else {
                        heroPrivacyControlBlock
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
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

    private var heroPrivacyControlBlock: some View {
        let mode = model.settings.privacyMode
        let shieldColor: Color = {
            switch mode {
            case .off: return Color(.secondaryLabel)
            case .standard: return DSTheme.sapphire
            case .strict: return .orange
            }
        }()

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: mode == .off ? "shield" : "shield.lefthalf.filled")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(shieldColor)
                Text(t("隐私保护"))
                    .font(.headline.weight(.bold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .accessibilityIdentifier("homeConnectionStatus")
                Spacer(minLength: 4)
                Button {
                    activeHomeAlert = .privacyHelp
                } label: {
                    Image(systemName: "info.circle")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(t("隐私保护说明"))
            }

            HStack(spacing: 2) {
                ForEach(UserSettings.PrivacyProtectionMode.allCases) { option in
                    privacyModeOptionButton(option: option, isSelected: mode == option)
                }
            }
            .padding(3)
            .background(
                Capsule()
                    .fill(isDark ? Color.white.opacity(0.06) : Color(.tertiarySystemFill))
                    .overlay(
                        Capsule()
                            .strokeBorder(isDark ? Color.white.opacity(0.09) : Color.black.opacity(0.04), lineWidth: 0.75)
                    )
            )
            .accessibilityIdentifier("homePrivacyModePicker")

            Text(t(LocalizedText(mode.homeShortCaption)))
                .font(.caption2)
                .foregroundStyle(mode == .strict ? Color.orange : Color(.secondaryLabel))
                .lineLimit(1)
                .minimumScaleFactor(0.85)
        }
    }

    private func privacyModeOptionButton(option: UserSettings.PrivacyProtectionMode, isSelected: Bool) -> some View {
        let pillTint: Color = {
            switch option {
            case .off: return isDark ? Color.white.opacity(0.18) : Color(.systemBackground)
            case .standard: return DSTheme.sapphire
            case .strict: return Color.orange
            }
        }()
        let labelColor: Color = isSelected
            ? (option == .off && !isDark ? Color.primary : Color.white)
            : Color.secondary
        return Button {
            guard !isSelected else { return }
            var value = model.settings
            value.privacyMode = option
            withAnimation(.spring(response: 0.26, dampingFraction: 0.84)) {
                try? model.applySettings(value)
            }
        } label: {
            Text(t(LocalizedText(option.label)))
                .font(.caption.weight(isSelected ? .semibold : .medium))
                .foregroundStyle(labelColor)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
                .background {
                    if isSelected {
                        privacyModeActivePill(option: option, isDark: isDark, pillTint: pillTint)
                    }
                }
        }
        .buttonStyle(.plain)
        .sensoryFeedback(.selection, trigger: model.settings.privacyMode)
    }

    @ViewBuilder
    private func privacyModeActivePill(option: UserSettings.PrivacyProtectionMode, isDark: Bool, pillTint: Color) -> some View {
        let topColor: Color = (isDark && option != .off) ? pillTint.opacity(0.85) : pillTint
        let bottomColor: Color = (isDark && option != .off) ? pillTint.opacity(0.55) : pillTint
        let strokeColor: Color = isDark
            ? Color.white.opacity(option == .off ? 0.20 : 0.35)
            : Color.black.opacity(0.06)
        let shadowBase: Color = option == .off ? Color.black : pillTint
        let shadowOpacity: Double = isDark ? 0.22 : 0.12
        Capsule()
            .fill(LinearGradient(colors: [topColor, bottomColor], startPoint: .top, endPoint: .bottom))
            .overlay(Capsule().strokeBorder(strokeColor, lineWidth: 0.75))
            .shadow(color: shadowBase.opacity(shadowOpacity), radius: 3, y: 1)
            .matchedGeometryEffect(id: "privacyActivePill", in: privacySwitchNamespace)
    }

    func cardSurface(cornerRadius: CGFloat) -> some View {
        RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
            .fill(isDark ? Color(white: 0.11).opacity(0.94) : Color(.secondarySystemGroupedBackground))
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(
                        LinearGradient(
                            colors: isDark
                                ? [Color.white.opacity(0.14), Color.white.opacity(0.05)]
                                : [Color.black.opacity(0.06), Color.black.opacity(0.04)],
                            startPoint: .top,
                            endPoint: .bottom
                        ),
                        lineWidth: 1
                    )
            )
            .shadow(color: Color.black.opacity(isDark ? 0.28 : 0.05), radius: 12, y: 4)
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

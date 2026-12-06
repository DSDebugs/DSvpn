import SwiftUI
import UIKit

struct ContentView: View {
    var model: VPNModel
    @Environment(\.colorScheme) private var colorScheme
    @Namespace private var routingSwitchNamespace
    @State private var path: [Destination] = []
    @State private var showingNodePicker = false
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

            // Subtle ambient aurora glow
            RadialGradient(
                colors: model.connected
                    ? [
                        DSTheme.emerald.opacity(isDark ? 0.22 : 0.12),
                        DSTheme.cyan.opacity(isDark ? 0.10 : 0.05),
                        .clear
                    ]
                    : [
                        DSTheme.sapphire.opacity(isDark ? 0.14 : 0.07),
                        .clear
                    ],
                center: UnitPoint(x: 0.5, y: 0.44),
                startRadius: 20,
                endRadius: 300
            )
            .ignoresSafeArea()
            .allowsHitTesting(false)

            VStack(spacing: 16) {
                // Zone 1: Top Status / Preparation Progress / Exit Info Card
                topHeroCard
                    .padding(.top, 6)

                Spacer(minLength: 4)

                // Zone 2: Center Power Ring & Status Label
                VStack(spacing: 14) {
                    Button {
                        if model.active { model.disconnect() } else { Task { await model.connect() } }
                    } label: {
                        ConnectionPowerButton(status: model.displayedVPNStatus, diameter: 150)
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

                    centerStatusLabel
                }

                Spacer(minLength: 4)

                // Zone 3: 3-Column Live Telemetry Strip
                telemetryCard

                // Zone 4: Anchored Bottom Control Dock Card
                bottomDockCard
            }
            .padding(.horizontal, 18)
            .padding(.bottom, 20)
        }
        .animation(.easeInOut(duration: 0.30), value: model.connected)
        .animation(.easeInOut(duration: 0.25), value: model.showsPreparationDetail)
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
                        .foregroundStyle(model.connected ? DSTheme.emerald : DSTheme.sapphire)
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

    // MARK: - Zone 1: Top Card (Progress / Connected Exit / Ready)

    @ViewBuilder
    private var topHeroCard: some View {
        if model.showsPreparationDetail && !model.connected {
            preparationProgressCard
        } else if model.connected {
            connectedExitCard
        } else {
            readyStatusCard
        }
    }

    private var preparationProgressCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Text(model.progress.localizedDisplayTitle(in: model.settings.language))
                    .font(.subheadline.weight(.semibold).monospacedDigit())
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)

                Spacer(minLength: 6)

                if model.scanning {
                    Button {
                        model.pausePreparation()
                    } label: {
                        Text(t("暂停"))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(DSTheme.sapphire)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 5)
                            .background(Capsule().fill(DSTheme.sapphire.opacity(isDark ? 0.22 : 0.12)))
                    }
                    .buttonStyle(.plain)
                } else {
                    Button {
                        model.resumePreparation()
                    } label: {
                        Text(t(model.progress.stage == .failed ? "重试" : "继续"))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 5)
                            .background(Capsule().fill(DSTheme.sapphire))
                    }
                    .buttonStyle(.plain)
                }
            }

            // Stepped milestone progress bar (注册 -> 筛选 -> 测速 -> 就绪)
            PreparationStepTrack(
                fraction: max(0.05, min(1.0, model.progress.fraction)),
                stage: model.progress.stage,
                language: model.settings.language,
                isDark: isDark
            )

            HStack(spacing: 8) {
                Text(t(model.message))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Spacer(minLength: 6)
                Text("\(model.selected.kind.label) · \(model.addressFamily.label)")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(DSTheme.sapphire)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Capsule().fill(DSTheme.sapphire.opacity(isDark ? 0.18 : 0.10)))
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .background(cardSurface(cornerRadius: 20))
    }

    private var connectedExitCard: some View {
        VStack(alignment: .leading, spacing: 11) {
            HStack(spacing: 8) {
                Image(systemName: "checkmark.shield.fill")
                    .font(.subheadline)
                    .foregroundStyle(DSTheme.emerald)
                Text(t("已安全连接"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Spacer()
                if let connectedAt = model.connectedAt {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        Text(Self.formatDuration(max(0, context.date.timeIntervalSince(connectedAt))))
                            .font(.subheadline.weight(.medium).monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
            }

            HStack(alignment: .center, spacing: 10) {
                if let location = model.connectionLocation {
                    HStack(spacing: 6) {
                        Text(verbatim: location.flag)
                            .font(.title3)
                        Text(location.regionTitle(in: model.settings.language))
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                            .minimumScaleFactor(0.85)
                    }
                    .accessibilityIdentifier("connectionLocation")

                    Spacer(minLength: 6)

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
                                VStack(alignment: .trailing, spacing: 1) {
                                    Text(t("出口 IP"))
                                        .font(.system(size: 10, weight: .medium))
                                        .foregroundStyle(.secondary)
                                    Text(verbatim: ip)
                                        .font(.caption.weight(.medium).monospacedDigit())
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                }
                                Image(systemName: copiedIP ? "checkmark.circle.fill" : "doc.on.doc")
                                    .font(.caption)
                                    .foregroundStyle(copiedIP ? DSTheme.emerald : DSTheme.sapphire)
                            }
                        }
                        .buttonStyle(.plain)
                    }
                } else {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(DSTheme.emerald)
                            .frame(width: 8, height: 8)
                        Text(model.nodeName(model.selected))
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                    }
                    .accessibilityIdentifier("connectionLocation")
                    Spacer()
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .background(cardSurface(cornerRadius: 20))
    }

    private var readyStatusCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: "shield.lefthalf.filled")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Text(t("未连接 · 点击下方开启加密"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Spacer()
            }

            HStack(spacing: 8) {
                statusPill("\(model.selected.kind.label) · \(model.addressFamily.label)", tint: DSTheme.sapphire)
                if !model.endpoints.isEmpty {
                    statusPill("\(model.endpoints.count) \(t("条优选线路就绪"))", tint: DSTheme.emerald)
                } else {
                    statusPill(t("点击连接自动优选"), tint: .secondary)
                }
                Spacer(minLength: 0)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .background(cardSurface(cornerRadius: 20))
    }

    private func statusPill(_ text: String, tint: Color) -> some View {
        Text(text)
            .font(.caption2.weight(.medium))
            .foregroundStyle(tint == .secondary ? Color.secondary : tint)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(
                Capsule()
                    .fill(tint == .secondary
                          ? Color(.tertiarySystemFill)
                          : tint.opacity(isDark ? 0.18 : 0.10))
            )
    }

    // MARK: - Zone 2: Center Status Label

    @ViewBuilder
    private var centerStatusLabel: some View {
        if model.connected {
            Text(t("加密隧道运行中"))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(isDark ? DSTheme.emerald : DSTheme.emerald)
                .accessibilityIdentifier("homeConnectionStatus")
        } else if model.displayedVPNStatus == .connecting || model.displayedVPNStatus == .reasserting || model.switching {
            Text(t(LocalizedText(model.statusLabel)))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(DSTheme.sapphire)
                .accessibilityIdentifier("homeConnectionStatus")
        } else if model.scanning {
            Text(t("正在智能优选线路…"))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(DSTheme.sapphire)
                .accessibilityIdentifier("homeConnectionStatus")
        } else {
            Text(t("点击一键连接"))
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.secondary)
                .opacity(model.hasLoadedVPNStatus ? 1 : 0)
                .accessibilityIdentifier("homeConnectionStatus")
        }
    }

    // MARK: - Zone 3: 3-Column Live Telemetry Card

    private var telemetryCard: some View {
        let displayLatency: Int? = model.connected
            ? model.connectionLatency
            : model.latency(for: model.displayAutomatic ? model.automaticEndpoint : model.displaySelected)
        return HStack(spacing: 0) {
            telemetryCell(
                title: t(model.connected ? "当前延迟" : "最优延迟"),
                value: displayLatency.map { $0 > 0 ? "\($0) ms" : "--" } ?? "--",
                valueColor: displayLatency.map { $0 > 0 ? DSTheme.latencyColor($0) : .primary } ?? .secondary
            )
            .accessibilityIdentifier("connectionLatency")

            Divider().frame(height: 30)

            telemetryCell(
                title: t("下行 ↓"),
                value: model.connected ? VPNModel.formatSpeed(model.downloadBytesPerSecond) : "--",
                valueColor: model.connected ? .primary : .secondary
            )

            Divider().frame(height: 30)

            telemetryCell(
                title: t("上行 ↑"),
                value: model.connected ? VPNModel.formatSpeed(model.uploadBytesPerSecond) : "--",
                valueColor: model.connected ? .primary : .secondary
            )
        }
        .padding(.vertical, 12)
        .background(cardSurface(cornerRadius: 18))
    }

    private func telemetryCell(title: String, value: String, valueColor: Color) -> some View {
        VStack(spacing: 4) {
            Text(title)
                .font(.caption2.weight(.medium))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.subheadline.weight(.semibold).monospacedDigit())
                .foregroundStyle(valueColor)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity)
    }

    // MARK: - Zone 4: Anchored Bottom Control Dock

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
            .padding(.horizontal, 16)
            .padding(.vertical, 12)

            Divider().padding(.horizontal, 16)

            // Row 2: 当前线路 + 跳转新版选线页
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
                .padding(.horizontal, 16)
                .padding(.vertical, 13)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("nodePickerButton")

            Divider().padding(.horizontal, 16)

            // Row 3: 传输协议与安全状态
            HStack(spacing: 10) {
                Text(t("传输协议"))
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.primary)

                Spacer()

                Text(protocolSummaryLabel)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 13)
        }
        .background(cardSurface(cornerRadius: 22))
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
        .accessibilityIdentifier("routingModeButton")
    }

    private func routingSegment(mode: RoutingMode, title: String) -> some View {
        let isSelected = model.settings.routing.mode == mode
        return Button {
            guard !isSelected else { return }
            withAnimation(.spring(response: 0.28, dampingFraction: 0.82)) {
                model.selectRoutingMode(mode)
            }
        } label: {
            Text(title)
                .font(.caption.weight(isSelected ? .semibold : .medium))
                .foregroundStyle(
                    isSelected
                        ? (isDark ? Color.white : Color.primary)
                        : Color.secondary
                )
                .padding(.horizontal, 14)
                .padding(.vertical, 7)
                .background {
                    if isSelected {
                        Capsule()
                            .fill(isDark ? DSTheme.sapphire : Color(.systemBackground))
                            .shadow(color: Color.black.opacity(isDark ? 0.22 : 0.10), radius: 4, y: 1)
                            .matchedGeometryEffect(id: "routingActivePill", in: routingSwitchNamespace)
                    }
                }
        }
        .buttonStyle(.plain)
        .sensoryFeedback(.selection, trigger: model.settings.routing.mode)
    }

    private func cardSurface(cornerRadius: CGFloat) -> some View {
        RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
            .fill(isDark ? Color(white: 0.11).opacity(0.92) : Color(.secondarySystemGroupedBackground))
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(
                        isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.05),
                        lineWidth: 1
                    )
            )
            .shadow(color: Color.black.opacity(isDark ? 0.24 : 0.05), radius: 12, y: 4)
    }

    private var nodeSummaryLabel: String {
        if model.scanning && model.endpoints.isEmpty {
            return t("优选进行中")
        }
        if model.connected, let loc = model.connectionLocation {
            return "\(model.nodeName(model.displaySelected)) · \(loc.flag) \(loc.colo)"
        }
        if model.displayAutomatic {
            if model.endpoints.contains(model.automaticEndpoint) {
                return "\(t("自动")) · \(model.nodeName(model.automaticEndpoint))"
            }
            return t("自动选线")
        }
        return model.nodeName(model.displaySelected)
    }

    private var protocolSummaryLabel: String {
        if model.connected {
            return model.settings.dnsLeakProtection
                ? "\(model.selected.kind.label) · \(t("DNS 保护中"))"
                : "\(model.selected.kind.label) · \(model.addressFamily.label)"
        }
        return "\(model.selected.kind.label) · \(t(LocalizedText(model.settings.protocolPreference.label)))"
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
        case .checking, .credentials, .registering, .enrolling, .validating,
             .outerCredentials, .outerRegistering, .outerEnrolling, .outerValidating:
            return 0
        case .registered, .outerRegistered, .outerCandidates, .outerScreening, .candidates, .screening:
            return 1
        case .outerRetesting, .retesting, .ranking, .saving, .finalizing:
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
        VStack(spacing: 6) {
            GeometryReader { geo in
                let width = max(1, geo.size.width)
                let fillWidth = max(12, width * CGFloat(fraction))
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(isDark ? Color.white.opacity(0.10) : Color(.tertiarySystemFill))
                        .frame(height: 6)

                    Capsule()
                        .fill(
                            LinearGradient(
                                colors: [DSTheme.sapphire, DSTheme.cyan],
                                startPoint: .leading,
                                endPoint: .trailing
                            )
                        )
                        .frame(width: fillWidth, height: 6)
                        .animation(.easeInOut(duration: 0.28), value: fraction)

                    HStack {
                        ForEach(0..<4, id: \.self) { idx in
                            let reached = idx <= activeMilestoneIndex
                            Circle()
                                .fill(reached ? DSTheme.sapphire : (isDark ? Color(white: 0.28) : Color(.systemGray4)))
                                .frame(width: 9, height: 9)
                                .overlay(
                                    Circle()
                                        .stroke(isDark ? Color(white: 0.11) : Color(.secondarySystemGroupedBackground), lineWidth: 1.5)
                                )
                            if idx < 3 { Spacer() }
                        }
                    }
                }
            }
            .frame(height: 10)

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

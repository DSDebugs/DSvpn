import SwiftUI
import UIKit

extension ContentView {
    // MARK: - Card 2: Full-Width Current Node Card

    var currentNodeCard: some View {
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

    var routingModeBentoCard: some View {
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

    func routingSegment(mode: RoutingMode, title: String) -> some View {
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

    var autoFailoverBentoCard: some View {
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

    var protocolBentoCard: some View {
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

    var todayUpDownTelemetryCell: some View {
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

    var trafficStatsBentoCard: some View {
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

    var nodeCacheBentoCard: some View {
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

    func protocolShortLabel(_ pref: UserSettings.ProtocolPreference) -> String {
        switch pref {
        case .auto: return t("自动")
        case .awg: return "AWG"
        case .wg: return "WG"
        }
    }

    func protocolTraitText(_ pref: UserSettings.ProtocolPreference) -> String {
        switch pref {
        case .auto: return t("双协议择优")
        case .awg: return t("抗干扰混淆")
        case .wg: return t("标准轻量")
        }
    }

}

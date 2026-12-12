import Charts
import SwiftUI

/// Reusable slim blue/emerald download-vs-upload proportion bar used on Home and Traffic Detail screens.
struct TrafficRatioBar: View {
    let downloadRatio: Double
    let hasData: Bool
    var height: CGFloat = 5
    var isDark: Bool = false
    var uploadFirst: Bool = false

    var body: some View {
        GeometryReader { geo in
            let width = geo.size.width
            let clamped = max(0, min(1, downloadRatio))
            let uploadRatio = 1.0 - clamped
            let hasBoth = hasData && clamped > 0.001 && uploadRatio > 0.001
            let gap: CGFloat = hasBoth ? 2 : 0
            let usable = max(0, width - gap)
            let minSeg: CGFloat = uploadFirst ? 6 : 4
            let ulWidthRaw = hasData ? (uploadRatio > 0.001 ? max(minSeg, usable * uploadRatio) : 0) : 0
            let dlWidthRaw = hasData ? (clamped > 0.001 ? max(minSeg, usable * clamped) : 0) : 0
            let ulWidth = uploadFirst ? min(usable, ulWidthRaw) : max(0, usable - min(usable, dlWidthRaw))
            let dlWidth = uploadFirst ? max(0, usable - ulWidth) : min(usable, dlWidthRaw)

            ZStack(alignment: .leading) {
                Capsule()
                    .fill(isDark ? Color.white.opacity(0.10) : Color(.systemGray5))
                if hasData {
                    HStack(spacing: gap) {
                        if uploadFirst {
                            if ulWidth > 0 {
                                Capsule()
                                    .fill(DSTheme.emerald)
                                    .frame(width: min(width, ulWidth))
                            }
                            if dlWidth > 0 {
                                Capsule()
                                    .fill(DSTheme.sapphire)
                                    .frame(width: min(width, dlWidth))
                            }
                        } else {
                            if dlWidth > 0 {
                                Capsule()
                                    .fill(DSTheme.sapphire)
                                    .frame(width: min(width, dlWidth))
                            }
                            if ulWidth > 0 {
                                Capsule()
                                    .fill(DSTheme.emerald)
                                    .frame(width: min(width, ulWidth))
                            }
                        }
                    }
                    .animation(.easeInOut(duration: 0.35), value: downloadRatio)
                }
            }
        }
        .frame(height: height)
    }
}

struct TrafficStatsView: View {
    var model: VPNModel
    @Environment(\.colorScheme) private var colorScheme
    @State private var selectedPeriod: UserSettings.TrafficDisplayPeriod
    @State private var selectedDayLabel: String?

    init(model: VPNModel) {
        self.model = model
        _selectedPeriod = State(initialValue: model.settings.trafficDisplayPeriod)
    }

    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private var summary: TrafficSummary {
        model.trafficStats.summary(for: selectedPeriod, billingDay: model.settings.trafficBillingDay)
    }

    private var dailySeries: [DailyTrafficRecord] {
        model.trafficStats.dailySeries(for: selectedPeriod, billingDay: model.settings.trafficBillingDay)
    }

    private struct ChartBarItem: Identifiable {
        let id: String
        let dayKey: String
        let axisLabel: String
        let direction: String
        let megabytes: Double
    }

    private var chartItems: [ChartBarItem] {
        let series = dailySeries
        let useWeekday = series.count <= 7
        var items: [ChartBarItem] = []
        items.reserveCapacity(series.count * 2)
        for rec in series {
            let label = Self.axisLabel(for: rec.dayKey, useWeekday: useWeekday)
            items.append(ChartBarItem(
                id: rec.dayKey + "-dl",
                dayKey: rec.dayKey,
                axisLabel: label,
                direction: "下载",
                megabytes: Double(rec.rxBytes) / 1_048_576.0
            ))
            items.append(ChartBarItem(
                id: rec.dayKey + "-ul",
                dayKey: rec.dayKey,
                axisLabel: label,
                direction: "上传",
                megabytes: Double(rec.txBytes) / 1_048_576.0
            ))
        }
        return items
    }

    private var selectedRecord: DailyTrafficRecord? {
        guard let selectedDayLabel else { return nil }
        let useWeekday = dailySeries.count <= 7
        return dailySeries.first { Self.axisLabel(for: $0.dayKey, useWeekday: useWeekday) == selectedDayLabel }
    }

    private var nonEmptyRecentDays: [DailyTrafficRecord] {
        dailySeries.filter { $0.totalBytes > 0 }.reversed()
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                Picker(t("统计周期"), selection: $selectedPeriod) {
                    ForEach(UserSettings.TrafficDisplayPeriod.allCases) { period in
                        Text(t(LocalizedText(period.label))).tag(period)
                    }
                }
                .pickerStyle(.segmented)
                .onChange(of: selectedPeriod) { _, _ in selectedDayLabel = nil }

                if !model.settings.trafficStatsEnabled {
                    pausedBanner
                }

                heroSummaryCard
                dailyTrendCard

                if model.settings.trafficSplitNetworkType {
                    networkDistributionCard
                }

                if !nonEmptyRecentDays.isEmpty {
                    dailyBreakdownCard
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 28)
        }
        .background(SettingsBentoBackground())
        .scrollIndicators(.hidden)
        .navigationTitle(t("流量统计"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                NavigationLink {
                    TrafficStatsSettingsView(model: model)
                } label: {
                    Image(systemName: "gearshape")
                        .font(.system(size: 16, weight: .medium))
                }
                .accessibilityLabel(t("流量统计设置"))
            }
        }
        .onChange(of: model.settings.trafficDisplayPeriod) { _, newValue in
            selectedPeriod = newValue
        }
        .task {
            while !Task.isCancelled {
                TrafficStatsStore.shared.touchViewerHeartbeat()
                model.refreshTrafficStats()
                do { try await Task.sleep(for: .seconds(2)) } catch { break }
            }
        }
        .preferredColorScheme(model.settings.theme.colorScheme)
    }

    private var pausedBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: "pause.circle.fill")
                .foregroundStyle(.orange)
            Text(t("流量统计已暂停，新产生的流量将不会被记录。"))
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(cardSurface(cornerRadius: 14))
    }

    private var heroSummaryCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(t(LocalizedText(selectedPeriod.heroTitle)))
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                Spacer()
                if selectedPeriod == .month {
                    Text("结算日 每月 \(model.settings.trafficBillingDay) 日")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            Text(VPNModel.formatTraffic(summary.totalBytes))
                .font(.system(size: 32, weight: .bold, design: .rounded).monospacedDigit())
                .foregroundStyle(.primary)

            TrafficRatioBar(
                downloadRatio: summary.downloadRatio,
                hasData: summary.totalBytes > 0,
                height: 6,
                isDark: isDark
            )

            HStack(spacing: 10) {
                metricPill(
                    icon: "arrow.down.circle.fill",
                    color: DSTheme.sapphire,
                    title: t("下载"),
                    value: VPNModel.formatTraffic(summary.rxBytes)
                )
                metricPill(
                    icon: "arrow.up.circle.fill",
                    color: DSTheme.emerald,
                    title: t("上传"),
                    value: VPNModel.formatTraffic(summary.txBytes)
                )
            }
        }
        .padding(16)
        .background(cardSurface(cornerRadius: 20))
    }

    private func metricPill(icon: String, color: Color, title: String, value: String) -> some View {
        HStack(spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 20))
                .foregroundStyle(color)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.subheadline.weight(.semibold).monospacedDigit())
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(color.opacity(isDark ? 0.14 : 0.09))
        )
    }

    private var dailyTrendCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(t("每日趋势"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Spacer()
                if let rec = selectedRecord {
                    Text("\(rec.dayKey.dropFirst(5)) · ↓ \(VPNModel.formatCompactTraffic(rec.rxBytes)) ↑ \(VPNModel.formatCompactTraffic(rec.txBytes))")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(DSTheme.sapphire)
                } else {
                    HStack(spacing: 10) {
                        legendDot(color: DSTheme.sapphire, label: t("下载"))
                        legendDot(color: DSTheme.emerald, label: t("上传"))
                    }
                }
            }

            Chart(chartItems) { item in
                BarMark(
                    x: .value("日期", item.axisLabel),
                    y: .value("MB", item.megabytes)
                )
                .foregroundStyle(by: .value("方向", item.direction))
                .cornerRadius(3)
            }
            .chartForegroundStyleScale([
                "下载": DSTheme.sapphire,
                "上传": DSTheme.emerald
            ])
            .chartLegend(.hidden)
            .chartXSelection(value: $selectedDayLabel)
            .chartYAxis {
                AxisMarks(position: .trailing, values: .automatic(desiredCount: 4)) { value in
                    AxisGridLine(stroke: StrokeStyle(lineWidth: 0.5))
                        .foregroundStyle(Color.secondary.opacity(0.2))
                    AxisValueLabel {
                        if let mb = value.as(Double.self) {
                            Text(Self.yAxisLabel(megabytes: mb))
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .chartXAxis {
                AxisMarks { value in
                    AxisValueLabel {
                        if let text = value.as(String.self) {
                            Text(text)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .frame(height: 170)
        }
        .padding(16)
        .background(cardSurface(cornerRadius: 20))
    }

    private func legendDot(color: Color, label: String) -> some View {
        HStack(spacing: 4) {
            Circle().fill(color).frame(width: 6, height: 6)
            Text(label).font(.caption2).foregroundStyle(.secondary)
        }
    }

    private var networkDistributionCard: some View {
        let wifiBytes = summary.wifiBytes
        let cellBytes = summary.cellularBytes
        let total = summary.networkTotalBytes
        let wifiPct = total > 0 ? Int((Double(wifiBytes) / Double(total) * 100).rounded()) : 0
        let cellPct = total > 0 ? max(0, 100 - wifiPct) : 0

        return VStack(alignment: .leading, spacing: 12) {
            Text(t("网络分布"))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.primary)

            GeometryReader { geo in
                let width = geo.size.width
                let ratio = summary.wifiRatio
                let gap: CGFloat = (total > 0 && ratio > 0.02 && ratio < 0.98) ? 2 : 0
                let usable = max(0, width - gap)
                let wWidth = total > 0 ? max(ratio > 0 ? 4 : 0, usable * ratio) : 0
                let cWidth = total > 0 ? max(ratio < 1 ? 4 : 0, usable - wWidth) : 0

                ZStack(alignment: .leading) {
                    Capsule().fill(isDark ? Color.white.opacity(0.10) : Color(.systemGray5))
                    if total > 0 {
                        HStack(spacing: gap) {
                            if wWidth > 0 {
                                Capsule().fill(DSTheme.sapphire).frame(width: min(width, wWidth))
                            }
                            if cWidth > 0 {
                                Capsule().fill(Color.orange).frame(width: min(width, cWidth))
                            }
                        }
                    }
                }
            }
            .frame(height: 7)

            VStack(spacing: 8) {
                networkRow(color: DSTheme.sapphire, label: "Wi-Fi", bytes: wifiBytes, pct: wifiPct)
                networkRow(color: .orange, label: t("蜂窝"), bytes: cellBytes, pct: cellPct)
            }
        }
        .padding(16)
        .background(cardSurface(cornerRadius: 20))
    }

    private func networkRow(color: Color, label: String, bytes: UInt64, pct: Int) -> some View {
        HStack {
            HStack(spacing: 6) {
                Circle().fill(color).frame(width: 7, height: 7)
                Text(label)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.primary)
            }
            Spacer()
            Text("\(VPNModel.formatTraffic(bytes)) · \(pct)%")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
        }
    }

    private var dailyBreakdownCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(t("每日明细"))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.primary)

            ForEach(Array(nonEmptyRecentDays.prefix(14).enumerated()), id: \.element.id) { idx, rec in
                if idx > 0 {
                    Divider().opacity(isDark ? 0.25 : 0.6)
                }
                HStack {
                    Text(rec.dayKey)
                        .font(.caption.weight(.medium).monospacedDigit())
                        .foregroundStyle(.primary)
                    Spacer()
                    Text("↓ \(VPNModel.formatCompactTraffic(rec.rxBytes))  ↑ \(VPNModel.formatCompactTraffic(rec.txBytes))")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                    Text(VPNModel.formatTraffic(rec.totalBytes))
                        .font(.caption.weight(.semibold).monospacedDigit())
                        .foregroundStyle(.primary)
                        .frame(minWidth: 62, alignment: .trailing)
                }
            }
        }
        .padding(16)
        .background(cardSurface(cornerRadius: 20))
    }

    private func cardSurface(cornerRadius: CGFloat) -> some View {
        RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
            .fill(isDark ? Color(red: 0.11, green: 0.11, blue: 0.12) : Color(.secondarySystemGroupedBackground))
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.04), lineWidth: 0.5)
            )
    }

    private static func axisLabel(for dayKey: String, useWeekday: Bool) -> String {
        guard let date = TrafficStats.date(from: dayKey) else { return String(dayKey.suffix(5)) }
        if useWeekday {
            let wd = Calendar.current.component(.weekday, from: date)
            switch wd {
            case 1: return "周日"
            case 2: return "周一"
            case 3: return "周二"
            case 4: return "周三"
            case 5: return "周四"
            case 6: return "周五"
            case 7: return "周六"
            default: return String(dayKey.suffix(2))
            }
        }
        let parts = dayKey.split(separator: "-")
        guard parts.count == 3, let day = Int(parts[2]) else { return String(dayKey.suffix(2)) }
        return "\(day)日"
    }

    private static func yAxisLabel(megabytes: Double) -> String {
        if megabytes <= 0.01 { return "0" }
        if megabytes >= 1024 {
            return String(format: "%.1fG", megabytes / 1024.0)
        }
        return String(format: "%.0fM", megabytes)
    }
}

struct TrafficStatsSettingsView: View {
    var model: VPNModel

    private enum ClearAction: Identifiable {
        case today, month, all
        var id: Int { hashValue }
        var title: LocalizedText {
            switch self {
            case .today: return "清除今日流量？"
            case .month: return "重置本月统计？"
            case .all: return "清空全部历史记录？"
            }
        }
        var message: LocalizedText {
            switch self {
            case .today: return "将清零今天的上传与下载统计，并从累计流量中扣除今日用量。"
            case .month: return "将清除当前月度结算周期内的全部流量统计，无法恢复。"
            case .all: return "将清空所有历史日期的流量记录并将累计流量归零，无法恢复。"
            }
        }
    }

    private enum ActiveAlert {
        case clear(ClearAction)
        case validation(String)
    }

    @State private var activeAlert: ActiveAlert?

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    // Section 1: 统计配置
                    SettingsBentoSection(title: t("统计配置")) {
                        HStack(spacing: 12) {
                            SettingsGlassBadge(systemName: "chart.bar.fill", tint: DSTheme.sapphire)
                            Text(t("开启流量统计"))
                                .font(.body.weight(.medium))
                                .foregroundStyle(Color(.label))
                            Spacer(minLength: 10)
                            Toggle("", isOn: setting(\.trafficStatsEnabled))
                                .labelsHidden()
                                .tint(DSTheme.sapphire)
                        }
                        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                        .padding(.vertical, 11)

                        SettingsHairlineDivider()

                        NavigationLink {
                            SettingsSelectionList(
                                title: t("统计周期"),
                                choices: UserSettings.TrafficDisplayPeriod.allCases,
                                selection: setting(\.trafficDisplayPeriod)
                            ) { t(LocalizedText($0.label)) }
                        } label: {
                            HStack(spacing: 12) {
                                SettingsGlassBadge(systemName: "calendar.badge.clock", tint: .teal)
                                Text(t("统计周期"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 10)
                                Text(t(LocalizedText(model.settings.trafficDisplayPeriod.label)))
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                                chevronIcon
                            }
                            .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                            .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        SettingsHairlineDivider()

                        NavigationLink {
                            SettingsSelectionList(
                                title: t("月度结算日"),
                                choices: Array(1...28),
                                selection: setting(\.trafficBillingDay)
                            ) { "\(t("每月")) \($0) \(t("日"))" }
                        } label: {
                            HStack(spacing: 12) {
                                SettingsGlassBadge(systemName: "calendar", tint: .orange)
                                Text(t("月度结算日"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(Color(.label))
                                Spacer(minLength: 10)
                                Text("\(t("每月")) \(model.settings.trafficBillingDay) \(t("日"))")
                                    .font(.subheadline)
                                    .foregroundStyle(Color(.secondaryLabel))
                                    .lineLimit(1)
                                    .monospacedDigit()
                                chevronIcon
                            }
                            .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                            .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        SettingsHairlineDivider()

                        HStack(spacing: 12) {
                            SettingsGlassBadge(systemName: "wifi", tint: .indigo)
                            Text(t("区分 Wi-Fi 与蜂窝"))
                                .font(.body.weight(.medium))
                                .foregroundStyle(Color(.label))
                            Spacer(minLength: 10)
                            Toggle("", isOn: setting(\.trafficSplitNetworkType))
                                .labelsHidden()
                                .tint(DSTheme.sapphire)
                        }
                        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                        .padding(.vertical, 11)
                    }

                    // Section 2: 数据清理
                    SettingsBentoSection(title: t("数据清理")) {
                        destructiveRow(title: t("仅清除今日流量"), icon: "trash") {
                            activeAlert = .clear(.today)
                        }

                        SettingsHairlineDivider()

                        destructiveRow(title: t("重置本月统计"), icon: "arrow.counterclockwise") {
                            activeAlert = .clear(.month)
                        }

                        SettingsHairlineDivider()

                        destructiveRow(title: t("清空全部历史记录"), icon: "trash.slash") {
                            activeAlert = .clear(.all)
                        }
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(t("流量统计设置"))
        .navigationBarTitleDisplayMode(.inline)
        .alert(
            {
                switch activeAlert {
                case .clear(let action): return t(action.title)
                case .validation: return t("设置提示")
                case nil: return ""
                }
            }(),
            isPresented: Binding(get: { activeAlert != nil }, set: { if !$0 { activeAlert = nil } })
        ) {
            switch activeAlert {
            case .clear(let action):
                Button(t("取消"), role: .cancel) { activeAlert = nil }
                Button(t("确认清除"), role: .destructive) {
                    switch action {
                    case .today: model.clearTodayTraffic()
                    case .month: model.clearCurrentMonthTraffic()
                    case .all: model.clearAllTraffic()
                    }
                    activeAlert = nil
                }
            case .validation:
                Button(t("好")) { activeAlert = nil }
            case nil:
                EmptyView()
            }
        } message: {
            switch activeAlert {
            case .clear(let action): Text(t(action.message))
            case .validation(let msg): Text(msg)
            case nil: Text("")
            }
        }
        .preferredColorScheme(model.settings.theme.colorScheme)
    }

    private var chevronIcon: some View {
        Image(systemName: "chevron.right")
            .font(.caption.weight(.semibold))
            .foregroundStyle(Color(.tertiaryLabel))
    }

    private func destructiveRow(title: String, icon: String, action: @escaping () -> Void) -> some View {
        Button(role: .destructive, action: action) {
            HStack(spacing: 12) {
                SettingsGlassBadge(systemName: icon, tint: .red)
                Text(title)
                    .font(.body.weight(.medium))
                    .foregroundStyle(.red)
                Spacer()
                chevronIcon
            }
            .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
            .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func setting<Value>(_ keyPath: WritableKeyPath<UserSettings, Value>) -> Binding<Value> {
        Binding(
            get: { model.settings[keyPath: keyPath] },
            set: { newValue in
                var value = model.settings
                value[keyPath: keyPath] = newValue
                guard value != model.settings else { return }
                do { try model.applySettings(value) } catch { activeAlert = .validation(error.localizedDescription) }
            }
        )
    }
}

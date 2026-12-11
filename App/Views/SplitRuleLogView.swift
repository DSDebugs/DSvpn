import SwiftUI
import UIKit

struct SplitRuleLogView: View {
    var model: VPNModel
    @Environment(\.colorScheme) private var colorScheme

    enum ActionFilter: String, CaseIterable, Identifiable {
        case all, proxy, direct, reject
        var id: String { rawValue }
        var label: String {
            switch self {
            case .all: return "全部"
            case .proxy: return "代理"
            case .direct: return "直连"
            case .reject: return "拒绝"
            }
        }
    }

    enum ProtoFilter: String, CaseIterable, Identifiable {
        case all, tcp, udp, dns
        var id: String { rawValue }
        var label: String {
            switch self {
            case .all: return "全部协议"
            case .tcp: return "TCP"
            case .udp: return "UDP"
            case .dns: return "DNS"
            }
        }
    }

    @State private var snapshot = SplitRuleLogSnapshot.empty
    @State private var actionFilter: ActionFilter = .all
    @State private var protoFilter: ProtoFilter = .all
    @State private var searchText = ""
    @State private var paused = false
    @State private var selectedEntry: SplitRuleLogEntry?
    @State private var copiedToast: String?

    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private var filteredEntries: [SplitRuleLogEntry] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return snapshot.entries.filter { entry in
            switch actionFilter {
            case .all: break
            case .proxy: if entry.action != .proxy { return false }
            case .direct: if entry.action != .direct { return false }
            case .reject: if entry.action != .reject { return false }
            }
            switch protoFilter {
            case .all: break
            case .tcp: if entry.proto != "TCP" { return false }
            case .udp: if entry.proto != "UDP" { return false }
            case .dns: if entry.proto != "DNS" { return false }
            }
            if !q.isEmpty {
                let matchesHost = entry.host.lowercased().contains(q)
                let matchesIP = entry.resolvedIP.lowercased().contains(q)
                let matchesRule = entry.ruleDetail.lowercased().contains(q)
                if !matchesHost && !matchesIP && !matchesRule { return false }
            }
            return true
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 10) {
                statsFilterCard
                searchAndProtoBar
            }
            .padding(.horizontal, 16)
            .padding(.top, 10)
            .padding(.bottom, 10)

            if filteredEntries.isEmpty {
                emptyStateView
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(Array(filteredEntries.enumerated()), id: \.element.id) { index, entry in
                            logRow(entry)
                            if index + 1 < filteredEntries.count {
                                Divider()
                                    .padding(.leading, 18)
                            }
                        }
                    }
                    .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                    .background(
                        RoundedRectangle(cornerRadius: 18, style: .continuous)
                            .fill(Color(.secondarySystemGroupedBackground))
                            .shadow(color: Color.black.opacity(isDark ? 0 : 0.04), radius: 8, y: 2)
                    )
                    .padding(.horizontal, 16)
                    .padding(.bottom, 24)
                }
                .scrollIndicators(.hidden)
            }
        }
        .background(Color(.systemGroupedBackground).ignoresSafeArea())
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                VStack(spacing: 1) {
                    HStack(spacing: 5) {
                        Text(t("分流日志"))
                            .font(.headline)
                        Circle()
                            .fill(statusDotColor)
                            .frame(width: 7, height: 7)
                    }
                    Text(t(statusSubtitle))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            ToolbarItemGroup(placement: .navigationBarTrailing) {
                Button {
                    paused.toggle()
                } label: {
                    Image(systemName: paused ? "play.fill" : "pause")
                        .font(.subheadline.weight(.semibold))
                }
                .accessibilityLabel(t(paused ? "继续记录" : "暂停记录"))

                Button {
                    Task {
                        await model.clearSplitRuleLogs()
                        snapshot = .empty
                    }
                } label: {
                    Image(systemName: "trash")
                        .font(.subheadline.weight(.semibold))
                }
                .accessibilityLabel(t("清空日志"))
                .disabled(snapshot.entries.isEmpty)
            }
        }
        .overlay(alignment: .bottom) {
            if let toast = copiedToast {
                Text(toast)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(Capsule().fill(Color.black.opacity(0.78)))
                    .padding(.bottom, 20)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .sheet(item: $selectedEntry) { entry in
            SplitRuleLogDetailSheet(
                entry: entry,
                language: model.settings.language,
                onCopy: { text, label in
                    UIPasteboard.general.string = text
                    showToast(label)
                },
                onFilterHost: { host in
                    searchText = host
                    selectedEntry = nil
                },
                onQuickAddRule: { pattern, matchType, action in
                    Task {
                        let res = await model.addRuleFromSplitLog(pattern: pattern, matchType: matchType, action: action, originalAction: entry.action, originalDetail: entry.ruleDetail)
                        selectedEntry = nil
                        showToast(res.message)
                    }
                }
            )
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
            .preferredColorScheme(model.settings.theme.colorScheme)
        }
        .preferredColorScheme(model.settings.theme.colorScheme)
        .task {
            let initial = await Task.detached(priority: .userInitiated) {
                SplitRuleLogStore.shared.loadSnapshot()
            }.value
            if !Task.isCancelled { snapshot = initial }
            while !Task.isCancelled {
                if !paused, model.connected {
                    if let latest = await model.fetchSplitRuleLogs(), latest != snapshot {
                        snapshot = latest
                    }
                }
                do { try await Task.sleep(for: .milliseconds(800)) } catch { break }
            }
        }
    }

    // MARK: - Top Merged Interactive 4-Column Stats & Filter Card

    private var statsFilterCard: some View {
        HStack(spacing: 4) {
            ForEach(ActionFilter.allCases) { item in
                let selected = actionFilter == item
                let count = countFor(item)
                Button {
                    withAnimation(.snappy(duration: 0.2)) {
                        actionFilter = item
                    }
                } label: {
                    VStack(spacing: 3) {
                        Text(t(LocalizedText(item.label)))
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(selected ? .white.opacity(0.92) : .secondary)
                        Text("\(count)")
                            .font(.subheadline.weight(.bold))
                            .monospacedDigit()
                            .foregroundStyle(selected ? .white : filterAccentColor(item))
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(selected ? filterAccentColor(item) : Color.clear)
                    )
                }
                .buttonStyle(.plain)
            }
        }
        .padding(4)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(Color(.secondarySystemGroupedBackground))
                .shadow(color: Color.black.opacity(isDark ? 0 : 0.04), radius: 6, y: 2)
        )
    }

    // MARK: - Compact Search Bar + Inline Protocol Dropdown

    private var searchAndProtoBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .font(.footnote.weight(.medium))
                .foregroundStyle(.secondary)

            TextField(t("搜索域名、IP 或规则"), text: $searchText)
                .font(.subheadline)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)

            if !searchText.isEmpty {
                Button {
                    searchText = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.footnote)
                        .foregroundStyle(.tertiary)
                }
                .buttonStyle(.plain)
            }

            Menu {
                ForEach(ProtoFilter.allCases) { proto in
                    Button {
                        protoFilter = proto
                    } label: {
                        HStack {
                            Text(t(LocalizedText(proto.label)))
                            if protoFilter == proto {
                                Image(systemName: "checkmark")
                            }
                        }
                    }
                }
            } label: {
                HStack(spacing: 3) {
                    Text(t(LocalizedText(protoFilter.label)))
                        .font(.caption.weight(.semibold))
                    Image(systemName: "chevron.down")
                        .font(.system(size: 9, weight: .bold))
                }
                .foregroundStyle(protoFilter == .all ? .secondary : DSTheme.sapphire)
                .padding(.horizontal, 9)
                .padding(.vertical, 5)
                .background(
                    Capsule().fill(isDark ? Color.white.opacity(0.08) : Color(.systemGray6))
                )
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(Color(.secondarySystemGroupedBackground))
                .shadow(color: Color.black.opacity(isDark ? 0 : 0.03), radius: 5, y: 1)
        )
    }

    // MARK: - High-Density Unified Log Row

    private func logRow(_ entry: SplitRuleLogEntry) -> some View {
        Button {
            selectedEntry = entry
        } label: {
            HStack(spacing: 10) {
                RoundedRectangle(cornerRadius: 2, style: .continuous)
                    .fill(actionColor(entry.action))
                    .frame(width: 3)
                    .padding(.vertical, 3)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text("\(entry.proto) · \(Self.formatTime(entry.timestamp))")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(.secondary)
                            .monospacedDigit()

                        Spacer(minLength: 4)

                        Text(t(LocalizedText(entry.action.label)))
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(actionColor(entry.action))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(
                                Capsule().fill(actionColor(entry.action).opacity(isDark ? 0.22 : 0.12))
                            )
                    }

                    Text(entry.displayTarget)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)

                    Text(entry.ruleDetail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)

                    HStack(spacing: 8) {
                        Text(bottomLeftCaption(entry))
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                            .monospacedDigit()
                            .lineLimit(1)

                        Spacer(minLength: 4)

                        if entry.action == .proxy && (entry.rxBytes > 0 || entry.txBytes > 0) {
                            Text("↓ \(Self.formatBytes(entry.rxBytes))  ↑ \(Self.formatBytes(entry.txBytes))")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .monospacedDigit()
                        }
                    }
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .contextMenu {
            if let quickTarget = Self.defaultQuickRuleTarget(for: entry) {
                Section {
                    Button {
                        Task {
                            let res = await model.addRuleFromSplitLog(pattern: quickTarget.pattern, matchType: quickTarget.matchType, action: .proxy, originalAction: entry.action, originalDetail: entry.ruleDetail)
                            showToast(res.message)
                        }
                    } label: {
                        Label(t("设为代理"), systemImage: "globe")
                    }
                    Button {
                        Task {
                            let res = await model.addRuleFromSplitLog(pattern: quickTarget.pattern, matchType: quickTarget.matchType, action: .direct, originalAction: entry.action, originalDetail: entry.ruleDetail)
                            showToast(res.message)
                        }
                    } label: {
                        Label(t("设为直连"), systemImage: "arrow.forward.circle")
                    }
                    Button(role: .destructive) {
                        Task {
                            let res = await model.addRuleFromSplitLog(pattern: quickTarget.pattern, matchType: quickTarget.matchType, action: .reject, originalAction: entry.action, originalDetail: entry.ruleDetail)
                            showToast(res.message)
                        }
                    } label: {
                        Label(t("设为拒绝"), systemImage: "hand.raised")
                    }
                }
            }
            Button {
                UIPasteboard.general.string = entry.host
                showToast("已复制域名")
            } label: {
                Label(t("复制域名"), systemImage: "doc.on.doc")
            }
            if !entry.resolvedIP.isEmpty {
                Button {
                    UIPasteboard.general.string = entry.resolvedIP
                    showToast("已复制 IP")
                } label: {
                    Label(t("复制 IP"), systemImage: "network")
                }
            }
            Button {
                searchText = entry.host
            } label: {
                Label(t("仅看此域名"), systemImage: "line.3.horizontal.decrease.circle")
            }
        }
    }

    // MARK: - Empty State

    private var emptyStateView: some View {
        VStack(spacing: 10) {
            Spacer()
            Image(systemName: model.connected ? "doc.text.magnifyingglass" : "bolt.slash")
                .font(.system(size: 34, weight: .light))
                .foregroundStyle(.secondary)
            Text(t(emptyTitle))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.primary)
            Text(t(emptySubtitle))
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 36)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - Helpers

    private var statusDotColor: Color {
        if !model.connected { return Color(.systemGray3) }
        return paused ? .orange : DSTheme.emerald
    }

    private var statusSubtitle: LocalizedText {
        if !model.connected { return "未连接" }
        return paused ? "已暂停" : "实时记录中"
    }

    private var emptyTitle: LocalizedText {
        if !model.connected { return "VPN 未连接" }
        if !searchText.isEmpty || actionFilter != .all || protoFilter != .all { return "无匹配记录" }
        return "等待新的网络请求"
    }

    private var emptySubtitle: LocalizedText {
        if !model.connected { return "连接 VPN 后将自动记录代理、直连与广告拦截命中明细。" }
        if !searchText.isEmpty || actionFilter != .all || protoFilter != .all { return "尝试清空搜索词或切换筛选条件。" }
        return "浏览网页或打开应用后，分流命中记录会实时显示在这里。"
    }

    private func countFor(_ filter: ActionFilter) -> Int {
        switch filter {
        case .all: return snapshot.totalCount
        case .proxy: return snapshot.proxyCount
        case .direct: return snapshot.directCount
        case .reject: return snapshot.rejectCount
        }
    }

    private func filterAccentColor(_ filter: ActionFilter) -> Color {
        switch filter {
        case .all: return DSTheme.sapphire
        case .proxy: return DSTheme.sapphire
        case .direct: return DSTheme.emerald
        case .reject: return Color(.systemRed)
        }
    }

    private func actionColor(_ action: RuleAction) -> Color {
        switch action {
        case .proxy: return DSTheme.sapphire
        case .direct: return DSTheme.emerald
        case .reject: return Color(.systemRed)
        }
    }

    private func bottomLeftCaption(_ entry: SplitRuleLogEntry) -> String {
        if !entry.resolvedIP.isEmpty && !entry.note.isEmpty {
            return "\(entry.resolvedIP) · \(entry.note)"
        }
        if !entry.note.isEmpty { return entry.note }
        return entry.resolvedIP
    }

    private func showToast(_ text: String) {
        withAnimation(.easeInOut(duration: 0.2)) { copiedToast = text }
        Task {
            try? await Task.sleep(for: .seconds(1.5))
            await MainActor.run {
                withAnimation(.easeInOut(duration: 0.2)) {
                    if copiedToast == text { copiedToast = nil }
                }
            }
        }
    }

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    static func formatTime(_ ts: TimeInterval) -> String {
        timeFormatter.string(from: Date(timeIntervalSince1970: ts))
    }

    static func formatBytes(_ bytes: UInt64) -> String {
        if bytes < 1024 { return "\(bytes)B" }
        let kb = Double(bytes) / 1024.0
        if kb < 1024 { return String(format: "%.1fKB", kb) }
        let mb = kb / 1024.0
        return String(format: "%.1fMB", mb)
    }

    static func defaultQuickRuleTarget(for entry: SplitRuleLogEntry) -> (pattern: String, matchType: CustomRuleMatchType)? {
        let host = entry.host.trimmingCharacters(in: .whitespacesAndNewlines)
        if !host.isEmpty && !CustomSplitRuleHelper.isIPv6Literal(host) {
            if CustomSplitRuleHelper.detectIPv4(host) {
                return (host, .ip)
            }
            if let root = CustomSplitRuleHelper.extractRootDomain(from: host) {
                return (root, .suffix)
            }
            return (host, .exact)
        }
        let ip = entry.resolvedIP.trimmingCharacters(in: .whitespacesAndNewlines)
        if CustomSplitRuleHelper.detectIPv4(ip) {
            return (ip, .ip)
        }
        return nil
    }
}

// MARK: - Request Detail Half-Sheet

private struct SplitRuleLogDetailSheet: View {
    let entry: SplitRuleLogEntry
    let language: AppLanguage
    let onCopy: (String, String) -> Void
    let onFilterHost: (String) -> Void
    let onQuickAddRule: (String, CustomRuleMatchType, RuleAction) -> Void
    @State private var useRootDomain = true
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: language) }

    private var actionColor: Color {
        switch entry.action {
        case .proxy: return DSTheme.sapphire
        case .direct: return DSTheme.emerald
        case .reject: return Color(.systemRed)
        }
    }

    private static let fullTimeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "MM/dd HH:mm:ss"
        return f
    }()

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                // Header
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Text(entry.displayTarget)
                            .font(.headline)
                            .lineLimit(2)
                        Text(t(LocalizedText(entry.action.label)))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(actionColor)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(Capsule().fill(actionColor.opacity(isDark ? 0.22 : 0.12)))
                        Spacer(minLength: 0)
                    }
                    Text(entry.proto)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                // Key-value detail card
                VStack(spacing: 0) {
                    detailRow(t("命中策略"), value: t(LocalizedText(entry.action.label)), valueColor: actionColor)
                    Divider().padding(.leading, 14)
                    detailRow(t("规则来源"), value: entry.ruleDetail)
                    if !entry.resolvedIP.isEmpty {
                        Divider().padding(.leading, 14)
                        detailRow(t("目标地址"), value: entry.port > 0 ? "\(entry.resolvedIP):\(entry.port)" : entry.resolvedIP)
                    }
                    Divider().padding(.leading, 14)
                    detailRow(t("记录时间"), value: Self.fullTimeFormatter.string(from: Date(timeIntervalSince1970: entry.timestamp)))
                    if entry.action == .proxy && (entry.rxBytes > 0 || entry.txBytes > 0) {
                        Divider().padding(.leading, 14)
                        detailRow(t("会话流量"), value: "↓ \(SplitRuleLogView.formatBytes(entry.rxBytes))  ↑ \(SplitRuleLogView.formatBytes(entry.txBytes))")
                    } else if !entry.note.isEmpty {
                        Divider().padding(.leading, 14)
                        detailRow(t("处理结果"), value: entry.note)
                    }
                }
                .background(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .fill(Color(.secondarySystemGroupedBackground))
                )

                // One-tap add to Log Custom Rules
                quickRuleSection

                // Quick action buttons
                HStack(spacing: 10) {
                    Button {
                        onCopy(entry.host, "已复制域名")
                    } label: {
                        Text(t("复制域名"))
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 11)
                            .background(Capsule().fill(Color(.secondarySystemGroupedBackground)))
                    }
                    .buttonStyle(.plain)

                    if !entry.resolvedIP.isEmpty {
                        Button {
                            onCopy(entry.resolvedIP, "已复制 IP")
                        } label: {
                            Text(t("复制 IP"))
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 11)
                                .background(Capsule().fill(Color(.secondarySystemGroupedBackground)))
                        }
                        .buttonStyle(.plain)
                    }

                    Button {
                        onFilterHost(entry.host)
                    } label: {
                        Text(t("仅看此域名"))
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(DSTheme.sapphire)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 11)
                            .background(Capsule().fill(DSTheme.sapphire.opacity(isDark ? 0.22 : 0.12)))
                    }
                    .buttonStyle(.plain)
                }

                }
                .padding(.horizontal, 18)
                .padding(.top, 10)
                .padding(.bottom, 20)
            }
            .background(Color(.systemGroupedBackground))
            .navigationTitle(t("请求详情"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button {
                        dismiss()
                    } label: {
                        Image(systemName: "xmark")
                            .font(.footnote.weight(.bold))
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var quickRuleSection: some View {
        let host = entry.host.trimmingCharacters(in: .whitespacesAndNewlines)
        let rootDomain = CustomSplitRuleHelper.extractRootDomain(from: host)
        let hostIsIPv4 = CustomSplitRuleHelper.detectIPv4(host)
        let hostIsIPv6 = CustomSplitRuleHelper.isIPv6Literal(host)
        let resolvedIPv4 = CustomSplitRuleHelper.detectIPv4(entry.resolvedIP) ? entry.resolvedIP : nil

        let target: (pattern: String, matchType: CustomRuleMatchType)? = {
            if !host.isEmpty && !hostIsIPv6 {
                if hostIsIPv4 { return (host, .ip) }
                if let root = rootDomain, useRootDomain { return (root, .suffix) }
                return (host, .exact)
            }
            if let ip = resolvedIPv4 { return (ip, .ip) }
            return nil
        }()

        VStack(spacing: 10) {
            if let root = rootDomain {
                HStack(spacing: 4) {
                    Button {
                        withAnimation(.snappy(duration: 0.18)) { useRootDomain = true }
                    } label: {
                        Text("\(t("主域名")) *\(root.hasPrefix(".") ? root : "." + root)")
                            .font(.caption.weight(useRootDomain ? .semibold : .medium))
                            .foregroundStyle(useRootDomain ? .primary : .secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 7)
                            .padding(.horizontal, 8)
                            .background(
                                Capsule().fill(useRootDomain ? (isDark ? Color(white: 0.24) : Color.white) : Color.clear)
                            )
                    }
                    .buttonStyle(.plain)

                    Button {
                        withAnimation(.snappy(duration: 0.18)) { useRootDomain = false }
                    } label: {
                        Text("\(t("仅")) \(host)")
                            .font(.caption.weight(!useRootDomain ? .semibold : .medium))
                            .foregroundStyle(!useRootDomain ? .primary : .secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 7)
                            .padding(.horizontal, 8)
                            .background(
                                Capsule().fill(!useRootDomain ? (isDark ? Color(white: 0.24) : Color.white) : Color.clear)
                            )
                    }
                    .buttonStyle(.plain)
                }
                .padding(3)
                .background(Capsule().fill(isDark ? Color.white.opacity(0.08) : Color(.systemGray5)))
            }

            if let target {
                HStack(spacing: 8) {
                    quickRuleButton(title: t("设为代理"), color: DSTheme.sapphire) {
                        onQuickAddRule(target.pattern, target.matchType, .proxy)
                    }
                    quickRuleButton(title: t("设为直连"), color: DSTheme.emerald) {
                        onQuickAddRule(target.pattern, target.matchType, .direct)
                    }
                    quickRuleButton(title: t("设为拒绝"), color: Color(.systemRed)) {
                        onQuickAddRule(target.pattern, target.matchType, .reject)
                    }
                }
                Text(t("将自动写入「日志自定义规则」并立即生效"))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            } else {
                Text(t("当前分流索引暂不支持纯 IPv6 地址规则"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(Color(.secondarySystemGroupedBackground))
                    )
            }
        }
    }

    private func quickRuleButton(title: String, color: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 11)
                .background(Capsule().fill(color))
        }
        .buttonStyle(.plain)
    }

    private func detailRow(_ label: String, value: String, valueColor: Color = .primary) -> some View {
        HStack(spacing: 12) {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Spacer(minLength: 8)
            Text(value)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(valueColor)
                .multilineTextAlignment(.trailing)
                .lineLimit(2)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
    }
}

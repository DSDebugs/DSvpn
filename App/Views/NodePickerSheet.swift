import SwiftUI
import UIKit

struct NodePickerSheet: View {
    var model: VPNModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var copiedIP = false
    @State private var expandedGLaDOSGroups: Set<String> = []

    private var isDark: Bool { colorScheme == .dark }
    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    // 1. Live Exit & Speed Summary Card (when connected)
                    if model.connected {
                        liveExitSummaryCard
                    }

                    if model.settings.protocolPreference == .glados {
                        gladosNodeSection
                    } else {
                    // 2. Automatic Selection Toggle Card
                    automaticToggleCard

                    // 2.5 Inline Refresh Progress / Result Banner
                    if model.scanning || model.measuring {
                        HStack(spacing: 10) {
                            ProgressView().controlSize(.small)
                            Text(t(model.message))
                                .font(.caption)
                                .foregroundStyle(.primary)
                                .lineLimit(2)
                            Spacer()
                        }
                        .padding(12)
                        .background(
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .fill(DSTheme.sapphire.opacity(isDark ? 0.18 : 0.10))
                        )
                    } else if let notice = model.nodeRefreshNotice, !notice.isEmpty {
                        HStack(spacing: 8) {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundStyle(DSTheme.emerald)
                            Text(notice)
                                .font(.caption)
                                .foregroundStyle(.primary)
                                .multilineTextAlignment(.leading)
                            Spacer()
                            Button {
                                model.nodeRefreshNotice = nil
                            } label: {
                                Image(systemName: "xmark")
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(12)
                        .background(
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .fill(DSTheme.emerald.opacity(isDark ? 0.18 : 0.10))
                        )
                    }

                    // 3. Inline Switch Error Banner (if a switch attempt failed)
                    if let switchError = model.nodeSwitchError, !switchError.isEmpty {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text(switchError)
                                .font(.caption)
                                .foregroundStyle(.primary)
                                .multilineTextAlignment(.leading)
                            Spacer()
                            Button {
                                model.nodeSwitchError = nil
                            } label: {
                                Image(systemName: "xmark")
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(12)
                        .background(
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .fill(Color.orange.opacity(isDark ? 0.18 : 0.10))
                        )
                    }

                    // 4. Available Nodes Section
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 8) {
                            Text(t("可用线路"))
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Text(model.selected.kind.label)
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(DSTheme.sapphire)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Capsule().fill(DSTheme.sapphire.opacity(isDark ? 0.20 : 0.12)))
                            Spacer()
                            if !model.endpoints.isEmpty {
                                Text("\(model.endpoints.count) \(t("条"))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.horizontal, 4)

                        if model.endpoints.isEmpty {
                            emptyNodesCard
                        } else {
                            VStack(spacing: 10) {
                                ForEach(Array(model.endpoints.enumerated()), id: \.element.id) { index, endpoint in
                                    nodeCard(for: endpoint, index: index)
                                }
                            }
                        }
                    }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 10)
                .padding(.bottom, 24)
            }
            .scrollIndicators(.hidden)
            .background(Color(.systemGroupedBackground).ignoresSafeArea())
            .navigationTitle(t("选择线路"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(t("完成")) { dismiss() }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    if model.settings.protocolPreference == .glados {
                        HStack(spacing: 14) {
                            Button {
                                Task { await model.measureGLaDOSNodes() }
                            } label: {
                                if model.gladosMeasuring {
                                    ProgressView().controlSize(.small)
                                } else {
                                    Label(t("测速"), systemImage: "speedometer")
                                        .font(.subheadline)
                                }
                            }
                            .disabled(model.allGLaDOSNodes.isEmpty || model.gladosMeasuring)

                            NavigationLink {
                                GLaDOSSubscriptionsView(model: model)
                            } label: {
                                Image(systemName: "slider.horizontal.3")
                                    .font(.body)
                            }
                        }
                    } else {
                    Button {
                        model.refreshFromNodePicker()
                    } label: {
                        if model.measuring || model.scanning {
                            ProgressView().controlSize(.small)
                        } else {
                            Label(t("测速"), systemImage: "speedometer")
                                .font(.subheadline)
                        }
                    }
                    .disabled(!model.canRefreshFromNodePicker)
                    .accessibilityIdentifier("latencyTestButton")
                    }
                }
            }
        }
        .preferredColorScheme(model.settings.theme.colorScheme)
    }

    // MARK: - Live Exit Summary Card

    private var liveExitSummaryCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 8) {
                Text(t("当前出口"))
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                if let loc = model.connectionLocation {
                    Image(systemName: "globe")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(DSTheme.sapphire)
                    Text(loc.regionTitle(in: model.settings.language))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                } else {
                    Text(model.nodeName(model.displaySelected))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                }
                Spacer()
                Circle()
                    .fill(DSTheme.emerald)
                    .frame(width: 8, height: 8)
            }

            if let ip = model.connectionLocation?.ip {
                HStack(spacing: 8) {
                    Text(verbatim: ip)
                        .font(.subheadline.weight(.medium).monospacedDigit())
                        .foregroundStyle(.primary)
                    Spacer()
                    Button {
                        UIPasteboard.general.string = ip
                        copiedIP = true
                        Task {
                            try? await Task.sleep(for: .seconds(1.5))
                            copiedIP = false
                        }
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: copiedIP ? "checkmark.circle.fill" : "doc.on.doc")
                                .font(.caption)
                            Text(t(copiedIP ? "已复制" : "复制"))
                                .font(.caption2.weight(.medium))
                        }
                        .foregroundStyle(copiedIP ? DSTheme.emerald : DSTheme.sapphire)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(
                            Capsule().fill((copiedIP ? DSTheme.emerald : DSTheme.sapphire).opacity(isDark ? 0.20 : 0.10))
                        )
                    }
                    .buttonStyle(.plain)
                }
            }

            Divider()

            HStack(spacing: 0) {
                summaryMetric(
                    title: t("延迟"),
                    value: model.connectionLatency.flatMap { $0 > 0 ? "\($0) ms" : nil } ?? "--",
                    color: model.connectionLatency.flatMap { $0 > 0 ? DSTheme.latencyColor($0) : nil } ?? .secondary
                )
                Divider().frame(height: 26)
                summaryMetric(
                    title: t("今日流量"),
                    value: VPNModel.formatTraffic(model.todayTrafficBytes),
                    color: .primary
                )
                Divider().frame(height: 26)
                summaryMetric(
                    title: t("总流量"),
                    value: VPNModel.formatTraffic(model.totalTrafficBytes),
                    color: .primary
                )
            }
        }
        .padding(16)
        .background(cardSurface(highlighted: false))
    }

    private func summaryMetric(title: String, value: String, color: Color) -> some View {
        VStack(spacing: 3) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.subheadline.weight(.semibold).monospacedDigit())
                .foregroundStyle(color)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity)
    }

    // MARK: - Automatic Toggle Card

    private var automaticToggleCard: some View {
        Toggle(isOn: Binding(
            get: { model.displayAutomatic },
            set: { enabled in
                if enabled {
                    model.chooseAutomatic()
                } else if let first = model.endpoints.first {
                    model.chooseNode(first)
                }
            }
        )) {
            VStack(alignment: .leading, spacing: 3) {
                Text(t("自动优选线路"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                if model.displayAutomatic, model.endpoints.contains(model.automaticEndpoint) {
                    Text("\(t("当前分配")): \(model.nodeName(model.automaticEndpoint))")
                        .font(.caption)
                        .foregroundStyle(DSTheme.sapphire)
                } else {
                    Text(t("点击下方任意线路可手动锁定并切换"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .tint(DSTheme.emerald)
        .disabled(model.nodeSwitchingUnavailable)
        .accessibilityIdentifier("automaticNode")
        .padding(.horizontal, 16)
        .padding(.vertical, 13)
        .background(cardSurface(highlighted: false))
    }

    // MARK: - Node Card

    private func nodeCard(for endpoint: WARPEndpoint, index: Int) -> some View {
        let isSelected = !model.displayAutomatic && model.displaySelected == endpoint
        let isActiveAuto = model.displayAutomatic && model.automaticEndpoint == endpoint
        let isActive = isSelected || isActiveAuto
        let isSwitchingThis = model.switching && model.switchingTargetID == endpoint.id
        let knownLocation = model.location(for: endpoint)
        let probeSpeed = model.probeResult(for: endpoint)?.speedMbps

        return Button {
            model.chooseNode(endpoint)
            if !model.connected {
                dismiss()
            }
        } label: {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 6) {
                        if isActive && !isSwitchingThis {
                            Image(systemName: "checkmark.circle.fill")
                                .font(.footnote)
                                .foregroundStyle(DSTheme.sapphire)
                        }

                        Text(model.nodeName(endpoint))
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)

                        if let loc = knownLocation {
                            Text(loc.regionTitle(in: model.settings.language))
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(isActive ? DSTheme.sapphire : .secondary)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(
                                    Capsule().fill(
                                        isActive
                                            ? DSTheme.sapphire.opacity(isDark ? 0.20 : 0.12)
                                            : Color(.tertiarySystemFill)
                                    )
                                )
                                .lineLimit(1)
                        }

                        if isSwitchingThis {
                            Text(t("切换中…"))
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(DSTheme.sapphire)
                        }
                    }

                    HStack(spacing: 6) {
                        if let ip = knownLocation?.ip, !ip.isEmpty {
                            Text(verbatim: ip)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        } else {
                            Text(t("待检测"))
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                        }

                        if let mbps = probeSpeed {
                            Text("·")
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                            Text(String(format: "%.1f Mbps", mbps))
                                .font(.caption2.weight(.medium).monospacedDigit())
                                .foregroundStyle(DSTheme.emerald)
                        }
                    }
                    .lineLimit(1)
                }

                Spacer(minLength: 8)

                if isSwitchingThis {
                    ProgressView()
                        .controlSize(.small)
                        .tint(DSTheme.sapphire)
                } else {
                    latencyPill(for: endpoint, index: index)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .contentShape(Rectangle())
            .background(cardSurface(highlighted: isActive || isSwitchingThis))
        }
        .buttonStyle(.plain)
        .disabled(model.nodeSwitchingUnavailable)
        .opacity(model.nodeSwitchingUnavailable && !isSwitchingThis ? 0.65 : 1.0)
        .accessibilityIdentifier("endpoint\(index)")
    }

    @ViewBuilder
    private func latencyPill(for endpoint: WARPEndpoint, index: Int) -> some View {
        let busy = model.testingNodeIDs.contains(endpoint.id)
        let latency = model.latency(for: endpoint)
        if busy {
            ProgressView().controlSize(.small).tint(DSTheme.sapphire)
        } else {
            let color = DSTheme.latencyColor(latency)
            let label = latency.map { $0 < 0 ? t("超时") : ($0 > 0 ? "\($0) ms" : "—") } ?? "—"
            Text(label)
                .font(.caption.weight(.semibold).monospacedDigit())
                .foregroundStyle(color)
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(
                    Capsule()
                        .fill(color.opacity(isDark ? 0.20 : 0.12))
                )
                .accessibilityIdentifier("endpointLatency\(index)")
        }
    }

    private var emptyNodesCard: some View {
        HStack(spacing: 10) {
            if model.scanning {
                ProgressView().controlSize(.small)
                Text(t("正在智能优选最快线路…"))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                Text(t("暂无可用线路，请点击右上角刷新"))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(16)
        .background(cardSurface(highlighted: false))
    }

    private func cardSurface(highlighted: Bool) -> some View {
        RoundedRectangle(cornerRadius: 18, style: .continuous)
            .fill(isDark ? Color(white: 0.12) : Color(.secondarySystemGroupedBackground))
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(
                        highlighted
                            ? DSTheme.sapphire.opacity(isDark ? 0.85 : 0.75)
                            : (isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.05)),
                        lineWidth: highlighted ? 1.5 : 1
                    )
            )
    }

    private var gladosNodeSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Text(t("AnyTLS 节点分组"))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text("\(model.gladosGroups.count) 组 · \(model.allGLaDOSNodes.count) 条")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 4)

            if model.allGLaDOSNodes.isEmpty {
                VStack(spacing: 12) {
                    Image(systemName: "antenna.radiowaves.left.and.right.slash")
                        .font(.title2)
                        .foregroundStyle(.secondary)
                    Text(t("暂无 GLaDOS AnyTLS 节点"))
                        .font(.subheadline.weight(.semibold))
                    Text(t("导入订阅链接或手动添加 AnyTLS 节点后即可作为主线路连接。"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                    NavigationLink {
                        AnyTLSSubscriptionsManageView(model: model)
                    } label: {
                        Text(t("前往导入订阅"))
                            .font(.subheadline.weight(.semibold))
                            .padding(.horizontal, 18)
                            .padding(.vertical, 9)
                            .background(Capsule().fill(DSTheme.sapphire))
                            .foregroundStyle(.white)
                    }
                    .buttonStyle(.plain)
                }
                .frame(maxWidth: .infinity)
                .padding(24)
                .background(
                    RoundedRectangle(cornerRadius: 18, style: .continuous)
                        .fill(Color(.secondarySystemGroupedBackground))
                )
            } else {
                VStack(alignment: .leading, spacing: 14) {
                    ForEach(model.gladosSubscriptionSections) { subSec in
                        VStack(alignment: .leading, spacing: 8) {
                            if model.gladosSubscriptionSections.count > 1 {
                                Text(subSec.title)
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 4)
                            }
                            ForEach(subSec.groups) { section in
                                gladosGroupPickerCard(section)
                            }
                        }
                    }
                }
            }
        }
        .onAppear {
            model.reloadGLaDOSState()
            if expandedGLaDOSGroups.isEmpty {
                if case .pinnedNode(let nid) = model.gladosSelectionMode,
                   let match = model.gladosGroups.first(where: { $0.nodes.contains(where: { $0.id == nid }) }) {
                    expandedGLaDOSGroups.insert(match.id)
                } else if let pending = model.gladosGroups.first(where: { $0.group.isPendingGroup }) {
                    expandedGLaDOSGroups.insert(pending.id)
                }
            }
            if model.gladosLatenciesMs.isEmpty && !model.gladosMeasuring {
                Task { await model.measureGLaDOSNodes() }
            }
        }
    }

    private func gladosGroupPickerCard(_ section: VPNModel.GLaDOSGroupSection) -> some View {
        let group = section.group
        let isExpanded = expandedGLaDOSGroups.contains(group.id)
        let isGroupAutoSelected: Bool = {
            if case .groupAutoFastest(let gid) = model.gladosSelectionMode {
                return gid == group.id
            }
            return false
        }()
        let pinnedNode: AnyTLSNode? = {
            if case .pinnedNode(let nid) = model.gladosSelectionMode {
                return section.nodes.first(where: { $0.id == nid })
            }
            return nil
        }()
        let fastest = model.fastestNode(inGroupID: group.id)

        return VStack(spacing: 0) {
            HStack(spacing: 10) {
                Button {
                    model.selectGLaDOSGroupAutoFastest(group.id)
                    dismiss()
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: isGroupAutoSelected ? "checkmark.circle.fill" : "circle")
                            .font(.title3)
                            .foregroundStyle(isGroupAutoSelected ? DSTheme.sapphire : .secondary)

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(group.name)
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.primary)
                                Text("\(section.nodes.count) 条")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            if let pinned = pinnedNode {
                                Text("已指定：\(pinned.localizedDisplayName)")
                                    .font(.caption2)
                                    .foregroundStyle(DSTheme.emerald)
                                    .lineLimit(1)
                            } else if let best = fastest {
                                Text(isGroupAutoSelected ? "自动最快：\(best.node.localizedDisplayName)" : "最快：\(best.node.localizedDisplayName)")
                                    .font(.caption2)
                                    .foregroundStyle(isGroupAutoSelected ? DSTheme.sapphire : .secondary)
                                    .lineLimit(1)
                            }
                        }

                        Spacer(minLength: 6)

                        if let ms = fastest?.latencyMs {
                            let color = DSTheme.latencyColor(ms)
                            Text("最快 \(ms) ms")
                                .font(.caption2.weight(.semibold).monospacedDigit())
                                .foregroundStyle(color)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(Capsule().fill(color.opacity(isDark ? 0.20 : 0.12)))
                        } else if model.gladosMeasuring {
                            ProgressView().controlSize(.mini)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Button {
                    withAnimation(.spring(response: 0.24, dampingFraction: 0.86)) {
                        if isExpanded {
                            expandedGLaDOSGroups.remove(group.id)
                        } else {
                            expandedGLaDOSGroups.insert(group.id)
                        }
                    }
                } label: {
                    Image(systemName: isExpanded ? "chevron.up" : "chevron.down")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(6)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            .padding(14)

            if isExpanded {
                ForEach(section.nodes) { node in
                    Divider().padding(.leading, 14)
                    let isSelected = pinnedNode?.id == node.id
                    let ms = model.gladosLatenciesMs[node.id]
                    Button {
                        model.selectGLaDOSNode(node)
                        dismiss()
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                                .font(.body)
                                .foregroundStyle(isSelected ? DSTheme.emerald : .secondary)

                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 5) {
                                    Text(node.localizedDisplayName)
                                        .font(.subheadline.weight(.medium))
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                    if node.trafficMultiplier > 1.0 {
                                        Text("\(Int(node.trafficMultiplier))×")
                                            .font(.caption2.weight(.bold))
                                            .foregroundStyle(.orange)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Capsule().fill(Color.orange.opacity(0.15)))
                                    }
                                    if node.isFixedIP {
                                        Text("固定IP")
                                            .font(.caption2.weight(.semibold))
                                            .foregroundStyle(DSTheme.emerald)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Capsule().fill(DSTheme.emerald.opacity(0.15)))
                                    }
                                }
                                Text(node.tag)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }

                            Spacer()

                            if let ms {
                                let label = ms < 0 ? "超时" : "\(ms) ms"
                                Text(label)
                                    .font(.caption2.weight(.semibold).monospacedDigit())
                                    .foregroundStyle(DSTheme.latencyColor(ms))
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 11)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .background(cardSurface(highlighted: isGroupAutoSelected || pinnedNode != nil))
    }
}

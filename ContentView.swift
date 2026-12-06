import SwiftUI

struct ContentView: View {
    @ObservedObject var model: VPNModel
    @State private var legacyShowSettings = false
    @State private var path: [Destination] = []
    private enum Destination: Hashable { case settings }
    private var showSettings: Bool { legacyShowSettings || !path.isEmpty }
    @ScaledMetric(relativeTo: .caption) private var flagFontSize: CGFloat = 17
    @ScaledMetric(relativeTo: .caption) private var flagBaselineOffset: CGFloat = 2
    @ScaledMetric(relativeTo: .footnote) private var menuGroupWidth: CGFloat = 276
    private let orange = Color(red: 1, green: 0.38, blue: 0.08)
    private let connectionCard = RoundedRectangle(cornerRadius: 28)

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        if #available(iOS 16.0, *) {
            NavigationStack(path: $path) {
                home.navigationDestination(for: Destination.self) { _ in SettingsView(model: model) }
            }
        } else {
            NavigationView {
                ZStack {
                    home
                    NavigationLink(isActive: $legacyShowSettings) { SettingsView(model: model) } label: { EmptyView() }
                }
            }.navigationViewStyle(.stack)
        }
    }

    private var home: some View {
        ScrollView {
            VStack(spacing: 22) {
                VStack(spacing: 20) {
                    VStack(spacing: 7) {
                        let status: LocalizedText = model.connected ? "已连接"
                            : model.displayedVPNStatus == .connecting || model.displayedVPNStatus == .reasserting || model.switching ? "正在连接" : "未连接"
                        Text(t(status)).font(.subheadline.weight(.semibold))
                            .foregroundStyle(model.connected ? orange : Color.primary)
                            .opacity(model.hasLoadedVPNStatus ? 1 : 0)
                            .accessibilityIdentifier("homeConnectionStatus")
                        Button {
                            if model.active { model.disconnect() } else { Task { await model.connect() } }
                        } label: {
                            ConnectionPowerButton(status: model.displayedVPNStatus)
                                .id(model.hasLoadedVPNStatus)
                                .opacity(model.hasLoadedVPNStatus ? 1 : 0)
                        }.buttonStyle(.plain)
                            .accessibilityElement(children: .ignore)
                            .accessibilityAddTraits(.isButton)
                            .accessibilityLabel(t(model.active ? "断开连接" : "连接 WARP")).accessibilityValue(t(LocalizedText(model.statusLabel))).accessibilityIdentifier("connectButton")
                            .disabled(model.switching || model.disconnectingForOptimization || !model.active && (model.scanning || model.measuring || !model.cacheIsFresh))
                    }
                    preparation
                    connectionInfo
                }
                .padding(24).frame(maxWidth: .infinity)
                .background(Color(.secondarySystemGroupedBackground), in: connectionCard)
                .overlay {
                    if !model.scanning, let completedAt = model.optimizationCompletedAt {
                        OptimizationCompletionBorder(shape: connectionCard, completedAt: completedAt, tint: orange)
                            .id(completedAt)
                            .allowsHitTesting(false)
                            .accessibilityHidden(true)
                    }
                }

                homeMenus
                nodes
            }.padding(.horizontal, 22).padding(.top, 10).padding(.bottom, 22)
        }.id(model.settings.language).disabled(model.preparingApp || model.authorizingVPN).background(Color(.systemGroupedBackground))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Text("TrashVPN").font(.system(size: 22, weight: .bold, design: .rounded))
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button {
                        if #available(iOS 16.0, *) { path.append(.settings) }
                        else { legacyShowSettings = true }
                    } label: { Image(systemName: "gearshape") }
                        .disabled(model.preparingApp || model.authorizingVPN)
                        .accessibilityLabel(t("设置")).accessibilityIdentifier("settingsButton")
                }
            }
            .alert(t("连接提示"), isPresented: Binding(get: { model.errorMessage != nil && !showSettings }, set: { if !$0 { model.errorMessage = nil } })) {
                Button(t("好")) { model.errorMessage = nil }
            } message: { Text(model.errorMessage ?? "") }
    }

    private var homeMenus: some View {
        HStack(spacing: 0) {
            Menu {
                ForEach(RoutingMode.allCases) { mode in
                    Button { model.selectRoutingMode(mode) } label: {
                        if mode == model.settings.routing.mode { Label(t(mode.label), systemImage: "checkmark") }
                        else { Text(t(mode.label)) }
                    }
                }
            } label: {
                capsuleMenu(t(model.settings.routing.mode.label))
            }
            .accessibilityLabel(t("路由模式"))
            .accessibilityValue(t(model.settings.routing.mode.label))
            .accessibilityIdentifier("homeRoutingPicker")
            .frame(minWidth: 0, maxWidth: .infinity)

            Menu {
                ForEach(WARPProtocol.allCases) { kind in
                    Button { model.selectProtocol(kind) } label: {
                        if kind == model.settings.tunnelProtocol { Label(kind.label, systemImage: "checkmark") }
                        else { Text(kind.label) }
                    }
                }
            } label: {
                capsuleMenu(model.settings.tunnelProtocol.label)
            }
            .accessibilityLabel(t("隧道协议"))
            .accessibilityValue(model.settings.tunnelProtocol.label)
            .accessibilityIdentifier("homeProtocolPicker")
            .frame(minWidth: 0, maxWidth: .infinity)
        }
        .frame(maxWidth: menuGroupWidth)
        .disabled(!model.canChangeProtocol)
    }

    private func capsuleMenu(_ current: String) -> some View {
        HStack(spacing: 6) {
            Text(current).lineLimit(1).minimumScaleFactor(0.6).allowsTightening(true)
            Image(systemName: "chevron.up.chevron.down")
                .font(.caption2.weight(.semibold))
                .accessibilityHidden(true)
        }
        .font(.footnote.weight(.semibold))
        .foregroundStyle(orange)
        .padding(.horizontal, 13)
        .padding(.vertical, 9)
        .background(Color(.secondarySystemGroupedBackground), in: Capsule())
    }

    private var connectionInfo: some View {
        HStack {
            if model.connected {
                connectedLocation
                Spacer(minLength: 8)
                HStack(spacing: 5) {
                    Image(systemName: "timer").accessibilityHidden(true)
                    latencyValue(model.connectionLatency, identifier: "connectionLatency")
                }
            } else {
                Label(model.selected.kind.detail, systemImage: "lock.shield")
                Spacer()
                Text(model.addressFamily.label)
            }
        }.font(.caption).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
    }

    private var connectedLocation: some View {
        let location = model.connectionLocation
        return HStack(spacing: 12) {
            if let location {
                Text(verbatim: location.flag)
                    .font(.system(size: flagFontSize))
                    .offset(y: flagBaselineOffset)
            } else {
                Image(systemName: "flag")
            }
            HStack(spacing: 5) {
                Image(systemName: "server.rack")
                Text(verbatim: location?.colo ?? "—").monospacedDigit()
            }
        }
        .lineLimit(1)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(location?.localizedLabel(in: model.settings.language) ?? t("连接位置暂不可用"))
        .accessibilityIdentifier("connectionLocation")
    }

    private var preparation: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                if let title = model.homeProgressTitle {
                    Text(title).font(.caption).lineLimit(1).minimumScaleFactor(0.65)
                        .frame(maxWidth: .infinity, alignment: .leading).layoutPriority(1)
                        .accessibilityIdentifier("progressStage")
                } else {
                    Spacer(minLength: 0)
                }
                Button(t(model.scanning ? "暂停" : model.resumablePreparation && !model.active ? "继续优选" : "重新优选")) {
                    if model.scanning { model.stopScan() } else { model.scan() }
                }.font(.caption.weight(.semibold)).buttonStyle(.bordered).controlSize(.small)
                    .fixedSize().disabled(!model.canOptimize).accessibilityIdentifier("scanButton")
            }
            PreparationProgressBar(progress: model.progress, running: model.scanning, language: model.settings.language)
            if model.showsPreparationDetail {
                Text(t(model.message)).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("messageText")
            }
        }
    }

    private var nodes: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Text(t("选择节点")).font(.headline)
                    .frame(maxWidth: .infinity, alignment: .leading).accessibilityIdentifier("nodeSectionTitle")
                Button(t(model.measuring ? "停止" : "延迟")) { model.testCachedNodes() }
                    .font(.caption.weight(.semibold)).buttonStyle(.bordered).controlSize(.small)
                    .disabled(!model.measuring && !model.canTestCachedNodes)
                    .accessibilityIdentifier("latencyTestButton")
            }
            VStack(spacing: 10) {
                Button { model.chooseAutomatic() } label: {
                    nodeRow(title: "自动选择", checked: model.displayAutomatic, titleColor: orange) {
                        if model.endpoints.contains(model.automaticEndpoint) {
                            nodeLabel(t(LocalizedText(model.nodeName(model.automaticEndpoint))), color: orange)
                                .accessibilityIdentifier("automaticNodeName")
                        }
                    }
                }.buttonStyle(.plain).disabled(model.selectionUnavailable).accessibilityIdentifier("automaticNode")
                    .accessibilityValue(t(model.displayAutomatic ? "已选择" : "未选择"))
                ForEach(Array(model.endpoints.enumerated()), id: \.element.id) { index, endpoint in
                    Button { model.chooseNode(endpoint) } label: {
                        nodeRow(title: LocalizedText(model.nodeName(endpoint)), checked: !model.displayAutomatic && model.displaySelected == endpoint) {
                            latencyValue(model.latency(for: endpoint), busy: model.testingNodeIDs.contains(endpoint.id),
                                         identifier: "endpointLatency\(index)").frame(width: 70)
                        }
                    }.buttonStyle(.plain).disabled(model.selectionUnavailable).accessibilityIdentifier("endpoint\(index)")
                        .accessibilityValue(t(!model.displayAutomatic && model.displaySelected == endpoint ? "已选择" : "未选择"))
                }
            }
        }.padding(20).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 22))
    }
    private func nodeRow<Trailing: View>(title: LocalizedText, checked: Bool, titleColor: Color = .primary, @ViewBuilder trailing: () -> Trailing) -> some View {
        HStack(spacing: 8) {
            Image(systemName: checked ? "checkmark.circle.fill" : "circle").font(.title3).foregroundStyle(checked ? orange : Color.secondary.opacity(0.4))
            nodeLabel(t(title), color: titleColor)
            Spacer(minLength: 2)
            trailing()
        }.padding(12).background(checked ? orange.opacity(0.08) : Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    private func nodeLabel(_ title: String, color: Color) -> some View {
        Text(title).font(.footnote.weight(.semibold)).foregroundStyle(color).lineLimit(1).minimumScaleFactor(0.8)
    }

    private func latencyValue(_ latency: Int?, busy: Bool = false, identifier: String) -> some View {
        let value = latency.map { $0 < 0 ? "-1" : "\($0) ms" }
        let accessibilityValue = busy ? t("测试中") : t(LocalizedText(value ?? "未测试"))
        return Group {
            if busy { ProgressView().controlSize(.small).tint(orange) }
            else {
                Text(t(LocalizedText(value ?? "—"))).font(.caption.monospacedDigit())
                    .foregroundStyle(latency.map { $0 < 0 ? Color.red : Color.green } ?? .secondary)
                    .lineLimit(1).minimumScaleFactor(0.7)
            }
        }.accessibilityElement(children: .ignore).accessibilityLabel(accessibilityValue)
            .accessibilityValue(accessibilityValue).accessibilityIdentifier(identifier)
    }
}

private struct OptimizationCompletionBorder: View {
    let shape: RoundedRectangle
    let completedAt: Date
    let tint: Color
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var finished = false
    private static let duration = 2.4

    var body: some View {
        if !finished, scenePhase == .active, Date().timeIntervalSince(completedAt) < Self.duration {
            TimelineView(.animation(minimumInterval: 1.0 / 30, paused: reduceMotion)) { context in
                let progress = min(1, max(0, context.date.timeIntervalSince(completedAt) / Self.duration))
                if reduceMotion {
                    shape.strokeBorder(tint.opacity(0.65), lineWidth: 2)
                } else {
                    shape.strokeBorder(
                        AngularGradient(stops: [
                            .init(color: tint.opacity(0.16), location: 0),
                            .init(color: tint.opacity(0.16), location: 0.63),
                            .init(color: tint, location: 0.84),
                            .init(color: Color(red: 1, green: 0.84, blue: 0.42), location: 0.92),
                            .init(color: tint.opacity(0.16), location: 1)
                        ], center: .center, angle: .degrees(450 * progress - 90)),
                        lineWidth: 2
                    )
                    .opacity(min(1, progress * 12, (1 - progress) * 5))
                }
            }
            .task {
                let remaining = max(0, Self.duration - Date().timeIntervalSince(completedAt))
                do { try await Task.sleep(nanoseconds: UInt64(remaining * 1_000_000_000)) }
                catch { return }
                finished = true
            }
        }
    }
}

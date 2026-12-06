import SwiftUI

struct NodePickerSheet: View {
    var model: VPNModel
    @Environment(\.dismiss) private var dismiss

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        NavigationStack {
            List {
                Section {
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
                        VStack(alignment: .leading, spacing: 2) {
                            Text(t("自动选择最优线路（推荐）"))
                                .font(.subheadline.weight(.semibold))
                            if model.displayAutomatic, model.endpoints.contains(model.automaticEndpoint) {
                                Text(model.nodeName(model.automaticEndpoint))
                                    .font(.caption)
                                    .foregroundStyle(DSTheme.sapphire)
                            }
                        }
                    }
                    .tint(DSTheme.emerald)
                    .disabled(model.selectionUnavailable)
                    .accessibilityIdentifier("automaticNode")
                }

                Section {
                    if model.endpoints.isEmpty {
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
                        }
                        .padding(.vertical, 6)
                    } else {
                        ForEach(Array(model.endpoints.enumerated()), id: \.element.id) { index, endpoint in
                            let isSelected = !model.displayAutomatic && model.displaySelected == endpoint
                            let isActiveAuto = model.displayAutomatic && model.automaticEndpoint == endpoint
                            Button {
                                model.chooseNode(endpoint)
                                dismiss()
                            } label: {
                                HStack(spacing: 12) {
                                    Circle()
                                        .fill(DSTheme.latencyColor(model.latency(for: endpoint)))
                                        .frame(width: 8, height: 8)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(model.nodeName(endpoint))
                                            .font(.subheadline.weight(.medium))
                                            .foregroundStyle(.primary)
                                        Text(endpoint.address)
                                            .font(.caption2.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    latencyBadge(for: endpoint, index: index)
                                    if isSelected || isActiveAuto {
                                        Image(systemName: "checkmark")
                                            .font(.footnote.weight(.bold))
                                            .foregroundStyle(DSTheme.sapphire)
                                    }
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .disabled(model.selectionUnavailable)
                            .accessibilityIdentifier("endpoint\(index)")
                        }
                    }
                } header: {
                    HStack {
                        Text(t("可用线路"))
                        Spacer()
                        Text(model.selected.kind.label)
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(DSTheme.sapphire)
                    }
                }
            }
            .navigationTitle(t("选择线路"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(t("完成")) { dismiss() }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    HStack(spacing: 14) {
                        Button {
                            if model.connected {
                                Task { await model.measureCurrentNodeLatency() }
                            } else if model.canTestCachedNodes || model.measuring {
                                model.testCachedNodes()
                            } else if model.canOptimize {
                                model.scan()
                            }
                        } label: {
                            if model.measuring || model.scanning {
                                ProgressView().controlSize(.small)
                            } else {
                                Label(t("刷新"), systemImage: "arrow.clockwise")
                                    .font(.subheadline)
                            }
                        }
                        .disabled(!model.canTestCachedNodes && !model.canOptimize && !model.measuring)
                        .accessibilityIdentifier("latencyTestButton")
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func latencyBadge(for endpoint: WARPEndpoint, index: Int) -> some View {
        let busy = model.testingNodeIDs.contains(endpoint.id)
        let latency = model.latency(for: endpoint)
        if busy {
            ProgressView().controlSize(.small).tint(DSTheme.sapphire)
        } else {
            let label = latency.map { $0 < 0 ? t("超时") : "\($0) ms" } ?? "—"
            Text(label)
                .font(.caption.monospacedDigit())
                .foregroundStyle(DSTheme.latencyColor(latency))
                .accessibilityIdentifier("endpointLatency\(index)")
        }
    }
}

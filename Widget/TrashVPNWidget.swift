import AppIntents
import SwiftUI
import WidgetKit

struct VPNWidgetEntry: TimelineEntry {
    let date: Date
    let connected: Bool
    let language: AppLanguage
}

struct VPNWidgetProvider: TimelineProvider {
    func placeholder(in context: Context) -> VPNWidgetEntry {
        VPNWidgetEntry(date: Date(), connected: false, language: .current)
    }

    private func currentEntry(in context: Context) -> VPNWidgetEntry {
        if context.isPreview { return placeholder(in: context) }
        return VPNWidgetEntry(date: Date(), connected: VPNWidgetState.isConnected(), language: .current)
    }

    func getSnapshot(in context: Context, completion: @escaping (VPNWidgetEntry) -> Void) {
        completion(currentEntry(in: context))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<VPNWidgetEntry>) -> Void) {
        completion(Timeline(entries: [currentEntry(in: context)], policy: .never))
    }
}

struct VPNWidgetView: View {
    let entry: VPNWidgetEntry

    var body: some View {
        if #available(iOSApplicationExtension 17.0, *) {
            layout {
                Button(intent: ToggleVPNIntent(connect: !entry.connected)) { powerButton }
                    .buttonStyle(.plain)
                    .accessibilityLabel(action.localized(in: entry.language))
            }
            .containerBackground(for: .widget) { Color(.secondarySystemGroupedBackground) }
        } else {
            layout { powerButton.accessibilityHidden(true) }
                .background(Color(.secondarySystemGroupedBackground))
                .widgetURL((entry.connected ? VPNWidgetAction.disconnect : .connect).url)
        }
    }

    private var action: LocalizedText { entry.connected ? "断开连接" : "连接 WARP" }

    private var powerButton: some View {
        ConnectionPowerButton(status: entry.connected ? .connected : .disconnected, diameter: 74)
            .contentShape(Rectangle())
    }

    private func layout<Power: View>(@ViewBuilder power: () -> Power) -> some View {
        let status: LocalizedText = entry.connected ? "已连接" : "未连接"
        return VStack(spacing: 5) {
            power()
            Text(status.localized(in: entry.language))
                .font(.footnote.weight(.semibold))
                .foregroundStyle(entry.connected ? ConnectionPowerButton.orange : Color.primary)
                .lineLimit(1).minimumScaleFactor(0.7)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

@main
struct TrashVPNWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: VPNWidgetState.kind, provider: VPNWidgetProvider()) { entry in
            VPNWidgetView(entry: entry)
        }
        .configurationDisplayName("TrashVPN")
        .description(String(localized: "查看和切换 VPN 连接状态"))
        .supportedFamilies([.systemSmall])
    }
}

import SwiftUI

@main
struct DSVPNApp: App {
    @State private var model = VPNModel.shared
    @Environment(\.scenePhase) private var scenePhase

    init() {
        ForegroundNotificationDelegate.installIfNeeded()
        BackgroundRefreshManager.shared.register(model: VPNModel.shared)
    }

    var body: some Scene {
        WindowGroup {
            ContentView(model: model)
                .environment(\.locale, model.settings.language.locale)
                .environment(\.layoutDirection, model.settings.language.isRightToLeft ? .rightToLeft : .leftToRight)
                .preferredColorScheme(model.settings.theme.colorScheme)
                .tint(DSTheme.sapphire)
                .task {
                    await model.prepare()
                    await model.requestNotificationPermissionOnLaunchIfNeeded()
                }
                .task(id: scenePhase == .active) {
                    guard scenePhase == .active else { return }
                    while !Task.isCancelled {
                        _ = await model.refreshAllSplitRules(onlyDue: true)
                        do { try await Task.sleep(for: .seconds(30 * 60)) } catch { break }
                    }
                }
                .onChange(of: scenePhase) { _, phase in
                    if phase == .background {
                        model.enteredBackground()
                        BackgroundRefreshManager.shared.scheduleNextRefresh()
                    }
                    if phase == .active { model.enteredForeground() }
                }
        }
    }
}

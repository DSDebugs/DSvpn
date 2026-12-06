import SwiftUI

@main
struct TrashVPNApp: App {
    @StateObject private var model = VPNModel.shared
    @Environment(\.scenePhase) private var scenePhase
    @State private var showingTerms = false
    @State private var canStart = false
    @State private var pendingWidgetAction: VPNWidgetAction?

    var body: some Scene {
        WindowGroup {
            ContentView(model: model)
                .environment(\.locale, model.settings.language.locale)
                .environment(\.layoutDirection, model.settings.language.isRightToLeft ? .rightToLeft : .leftToRight)
                .preferredColorScheme(model.settings.theme.colorScheme)
                .allowsHitTesting(canStart)
                .accessibilityHidden(!canStart)
                .fullScreenCover(isPresented: $showingTerms, onDismiss: {
                    canStart = TermsOfUse.accepted
                    showingTerms = !canStart
                }) {
                    TermsOfUseView(language: model.settings.language) {
                        TermsOfUse.accept()
                        showingTerms = false
                    }
                }
                .tint(Color(red: 1, green: 0.38, blue: 0.08))
                .task { @MainActor in
                    guard !canStart, !showingTerms else { return }
                    showingTerms = TermsOfUse.shouldPresent()
                    canStart = !showingTerms
                }
                .task(id: canStart) {
                    if canStart {
                        await model.prepare()
                        runPendingWidgetAction()
                    }
                }
                .task(id: canStart && scenePhase == .active) {
                    guard canStart, scenePhase == .active else { return }
                    while !Task.isCancelled {
                        model.refreshRoutingIfNeeded()
                        do { try await Task.sleep(nanoseconds: 15 * 60 * 1_000_000_000) } catch { break }
                    }
                }
                .onOpenURL { url in
                    guard let action = VPNWidgetAction(url: url) else { return }
                    pendingWidgetAction = action
                    runPendingWidgetAction()
                }
                .onChange(of: scenePhase) { phase in
                    guard canStart else { return }
                    if phase == .background { model.enteredBackground() }
                    if phase == .active { model.enteredForeground() }
                }
        }
    }

    @MainActor private func runPendingWidgetAction() {
        guard canStart, model.hasLoadedVPNStatus, let action = pendingWidgetAction else { return }
        pendingWidgetAction = nil
        Task { await model.handleWidgetAction(action) }
    }
}

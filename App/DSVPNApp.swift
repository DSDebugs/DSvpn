import SwiftUI

@main
struct DSVPNApp: App {
    @State private var model = VPNModel.shared
    @Environment(\.scenePhase) private var scenePhase
    @State private var showingTerms = false
    @State private var canStart = false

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
                .tint(DSTheme.sapphire)
                .task { @MainActor in
                    guard !canStart, !showingTerms else { return }
                    showingTerms = TermsOfUse.shouldPresent()
                    canStart = !showingTerms
                }
                .task(id: canStart) {
                    if canStart {
                        await model.prepare()
                    }
                }
                .task(id: canStart && scenePhase == .active) {
                    guard canStart, scenePhase == .active else { return }
                    while !Task.isCancelled {
                        model.refreshRoutingIfNeeded()
                        do { try await Task.sleep(for: .seconds(15 * 60)) } catch { break }
                    }
                }
                .onChange(of: scenePhase) { _, phase in
                    guard canStart else { return }
                    if phase == .background { model.enteredBackground() }
                    if phase == .active { model.enteredForeground() }
                }
        }
    }
}

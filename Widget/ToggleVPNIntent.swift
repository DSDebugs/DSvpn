import AppIntents

@available(iOS 17.0, *)
struct ToggleVPNIntent: AppIntent {
    static let title: LocalizedStringResource = "查看和切换 VPN 连接状态"
    static let isDiscoverable = false
    @available(iOS 26.0, *)
    static var supportedModes: IntentModes { [.background, .foreground(.dynamic)] }
    #if compiler(>=6.4)
    @available(iOS 27.0, *)
    static var allowedExecutionTargets: IntentExecutionTargets { .main }
    #endif

    @Parameter(title: "连接 WARP")
    var connect: Bool

    init() {}
    init(connect: Bool) { self.connect = connect }

    @MainActor
    func perform() async throws -> some IntentResult {
        #if !VPN_WIDGET_EXTENSION
        let action: VPNWidgetAction = connect ? .connect : .disconnect
        let model = VPNModel.shared
        if !TermsOfUse.shouldPresent(), await model.handleInteractiveWidgetAction(action) {
            return .result()
        }
        if #available(iOS 26.0, *) {
            try await continueInForeground(alwaysConfirm: false)
        } else {
            try await requestToContinueInForeground()
        }
        if !TermsOfUse.shouldPresent() {
            await model.prepare()
            model.enteredForeground()
            // An existing cache can be used once the app is available to handle first-time VPN consent.
            if action == .disconnect || model.cacheIsFresh { await model.handleWidgetAction(action) }
        }
        #endif
        return .result()
    }
}

// The containing app performs the action with its existing VPN entitlement.
#if !VPN_WIDGET_EXTENSION
@available(iOS 17.0, *)
extension ToggleVPNIntent: ForegroundContinuableIntent {}
#endif

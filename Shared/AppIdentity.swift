import Foundation

/// Centralized application identifiers to avoid hardcoded bundle/group/scheme strings across targets.
enum AppIdentity {
    static let displayName = "DSVPN"
    static let author = "DS"
    static let fallbackVersion = "1.1.0"
    static let bundleID = "com.DSVPN.app"
    static let providerID = "com.DSVPN.app.PacketTunnel"
    static let appGroup = "group.com.DSVPN.app"
    static let widgetKind = "DSVPNConnection"
    static let keychainService = "com.DSVPN.app.warp.account.v1"
    static let diagnosticsSubsystem = "com.DSVPN.app"
    static let tunnelQueueLabel = "com.DSVPN.app.tunnel"
    static let physicalPathQueueLabel = "com.DSVPN.app.physical-path"
    static let traceQueueLabel = "DSVPN.trace"
    static let vpnDisplayDescription = "DSVPN · WARP"
    static let rulePrefix = "dsvpn"
    static let simulatorRuntimePrefix = "dsvpn"
    static let sharedKeychainSuffix = ".com.DSVPN.app.shared"
}

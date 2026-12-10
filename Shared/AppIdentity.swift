import Foundation

/// Centralized application identifiers with automatic runtime discovery from signed P12 profiles.
enum AppIdentity {
    static let displayName = "DSVPN"
    static let author = "DS"
    static let fallbackVersion = "3.0.51"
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

    /// Resolves the actual main app Bundle ID at runtime (stripping the extension suffix when inside any `.appex`).
    static var effectiveBundleID: String {
        guard let raw = Bundle.main.bundleIdentifier, !raw.isEmpty, !raw.contains("xctest") else {
            return bundleID
        }
        if raw.hasSuffix(".PacketTunnel") {
            return String(raw.dropLast(".PacketTunnel".count))
        }
        if Bundle.main.bundleURL.pathExtension == "appex", let dot = raw.lastIndex(of: ".") {
            let parent = String(raw[..<dot])
            if !parent.isEmpty { return parent }
        }
        return raw
    }

    /// Resolves the actual signed PacketTunnel extension Bundle ID (inspecting PlugIns/*.appex when in main app).
    static var effectiveProviderID: String {
        if Bundle.main.bundleURL.pathExtension == "appex",
           let id = Bundle.main.bundleIdentifier, !id.isEmpty {
            return id
        }
        if let pluginsURL = Bundle.main.builtInPlugInsURL,
           let items = try? FileManager.default.contentsOfDirectory(at: pluginsURL, includingPropertiesForKeys: nil) {
            for item in items where item.pathExtension == "appex" {
                if let bundle = Bundle(url: item),
                   let ext = bundle.object(forInfoDictionaryKey: "NSExtension") as? [String: Any],
                   ext["NSExtensionPointIdentifier"] as? String == "com.apple.networkextension.packet-tunnel",
                   let id = bundle.bundleIdentifier, !id.isEmpty {
                    return id
                }
            }
        }
        return "\(effectiveBundleID).PacketTunnel"
    }

    /// Resolves the active App Group from the signed provisioning profile first, then falls back to defaults.
    static var effectiveAppGroup: String {
        let fm = FileManager.default
        for candidate in EmbeddedProvisioning.current.appGroups {
            if fm.containerURL(forSecurityApplicationGroupIdentifier: candidate) != nil {
                return candidate
            }
        }
        if fm.containerURL(forSecurityApplicationGroupIdentifier: appGroup) != nil {
            return appGroup
        }
        let derived = "group.\(effectiveBundleID)"
        if fm.containerURL(forSecurityApplicationGroupIdentifier: derived) != nil {
            return derived
        }
        return EmbeddedProvisioning.current.appGroups.first ?? appGroup
    }

    /// Resolves a valid Keychain Access Group matching the signed P12 Team ID and entitlements.
    static var effectiveKeychainGroup: String? {
        let prov = EmbeddedProvisioning.current
        if let team = prov.teamID, !team.isEmpty {
            if prov.keychainGroups.contains("\(team).*") || prov.keychainGroups.contains("\(team)\(sharedKeychainSuffix)") {
                return "\(team)\(sharedKeychainSuffix)"
            }
            if let explicit = prov.keychainGroups.first(where: { $0.hasPrefix("\(team).") && !$0.hasSuffix("*") }) {
                return explicit
            }
        }
        if let group = Bundle.main.object(forInfoDictionaryKey: "WARPKeychainGroup") as? String,
           !group.contains("$("), !group.isEmpty {
            return group
        }
        return nil
    }
}

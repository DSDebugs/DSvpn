import Foundation
import os

/// Centralized application identifiers with automatic runtime discovery from signed P12 profiles.
enum AppIdentity {
    static let displayName = "DSVPN"
    static let author = "DS"
    static let fallbackVersion = "5.0.15"
    static let bundleID = "com.DSVPN.app"
    static let providerID = "com.DSVPN.app.PacketTunnel"
    static let appGroup = "group.com.DSVPN.app"
    static let widgetKind = "DSVPNConnection"
    static let keychainService = "com.DSVPN.app.warp.account.v1"
    static var diagnosticsSubsystem: String { effectiveBundleID }
    static var tunnelQueueLabel: String { "\(effectiveBundleID).tunnel" }
    static var physicalPathQueueLabel: String { "\(effectiveBundleID).physical-path" }
    static let traceQueueLabel = "DSVPN.trace"
    static let vpnDisplayDescription = "DSVPN · WARP"
    static let rulePrefix = "dsvpn"
    static let simulatorRuntimePrefix = "dsvpn"
    static let sharedKeychainSuffix = ".com.DSVPN.app.shared"
    static var effectiveSharedKeychainSuffix: String { ".\(effectiveBundleID).shared" }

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

    private static let appGroupStateLock = OSAllocatedUnfairLock<(adopted: String?, cachedDefault: String?)>(initialState: (nil, nil))

    /// Adopts the host app's verified App Group inside PacketTunnel to eliminate p12 re-signing split-brain.
    static func adoptProviderAppGroup(_ candidate: String?) {
        guard let candidate, !candidate.isEmpty,
              FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: candidate) != nil else { return }
        appGroupStateLock.withLock { $0.adopted = candidate }
    }

    static var effectiveAppGroup: String {
        if let existing = appGroupStateLock.withLock({ $0.adopted ?? $0.cachedDefault }) {
            return existing
        }
        let resolved = computeDefaultEffectiveAppGroup()
        return appGroupStateLock.withLock { st in
            if let adopted = st.adopted { return adopted }
            if let cached = st.cachedDefault { return cached }
            st.cachedDefault = resolved
            return resolved
        }
    }

    /// Resolves the default App Group deterministically, prioritizing the bundle-matched group.
    private static func computeDefaultEffectiveAppGroup() -> String {
        let fm = FileManager.default
        let derived = "group.\(effectiveBundleID)"
        if fm.containerURL(forSecurityApplicationGroupIdentifier: derived) != nil {
            return derived
        }
        let provisioningGroups = EmbeddedProvisioning.current.appGroups
        if let lastComp = effectiveBundleID.split(separator: ".").last.map(String.init), !lastComp.isEmpty {
            if let matched = provisioningGroups.first(where: {
                $0.hasSuffix(".\(lastComp)") && fm.containerURL(forSecurityApplicationGroupIdentifier: $0) != nil
            }) {
                return matched
            }
        }
        if fm.containerURL(forSecurityApplicationGroupIdentifier: appGroup) != nil {
            return appGroup
        }
        for candidate in provisioningGroups {
            if fm.containerURL(forSecurityApplicationGroupIdentifier: candidate) != nil {
                return candidate
            }
        }
        return provisioningGroups.first ?? appGroup
    }

    /// Resolves a valid Keychain Access Group matching the signed P12 Team ID and entitlements.
    static var effectiveKeychainGroup: String? {
        let prov = EmbeddedProvisioning.current
        if let team = prov.teamID, !team.isEmpty {
            let preferred = "\(team)\(effectiveSharedKeychainSuffix)"
            let legacy = "\(team)\(sharedKeychainSuffix)"
            if prov.keychainGroups.contains("\(team).*") || prov.keychainGroups.contains(preferred) {
                return preferred
            }
            if prov.keychainGroups.contains(legacy) {
                return legacy
            }
            if let explicit = prov.keychainGroups.first(where: { $0.hasPrefix("\(team).") && !$0.hasSuffix("*") }) {
                return explicit
            }
        }
        if let group = Bundle.main.object(forInfoDictionaryKey: "WARPKeychainGroup") as? String,
           !group.contains("$("), !group.isEmpty {
            if let team = prov.teamID, !team.isEmpty, !group.hasPrefix("\(team).") {
                return nil
            }
            // Reject stale Info.plist keychain group if the bundle ID was renamed by a p12 re-signing tool.
            if !group.hasSuffix(effectiveSharedKeychainSuffix) {
                return nil
            }
            return group
        }
        return nil
    }
}

import SwiftUI

enum TermsOfUse {
    private static let acceptanceKey = "com.leo.TrashVPN.terms.accepted.v2"
    private static let legacyAcceptanceKey = "com.leo.TrashVPN.terms.accepted.v1"
    static let website = URL(string: "https://itmanager.top/docs/ios-terms-of-use.html")!

    #if DEBUG
    private static let testPrefix = "--test-terms="
    private static var testSuite: String? {
        guard ProcessInfo.processInfo.arguments.contains("--test-offline-ui"),
              let argument = ProcessInfo.processInfo.arguments.first(where: { $0.hasPrefix(testPrefix) }) else { return nil }
        return "com.leo.TrashVPN.tests.terms." + argument.dropFirst(testPrefix.count)
    }
    #endif

    private static var defaults: UserDefaults {
        #if DEBUG
        if let testSuite, let testDefaults = UserDefaults(suiteName: testSuite) {
            return testDefaults
        }
        #endif
        return .standard
    }

    static var accepted: Bool { defaults.bool(forKey: acceptanceKey) }

    @MainActor
    static func shouldPresent() -> Bool {
        if accepted { return false }
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains("--test-offline-ui") {
            return testSuite != nil
        }
        #endif
        if defaults.bool(forKey: legacyAcceptanceKey) { return false }
        // Previous releases recorded their launch before they initialized the VPN.
        if let previousLaunch = try? InstalledUpgradeEnvironment().loadState(),
           [1, 2].contains(previousLaunch.schema), previousLaunch.lastBuild > 0,
           !previousLaunch.cleanupPending {
            return false
        }
        return true
    }

    static func accept() {
        defaults.set(true, forKey: acceptanceKey)
    }
}

struct TermsOfUseView: View {
    let language: AppLanguage
    let agree: () -> Void

    private static let blocks: [String] = {
        guard let url = Bundle.main.url(forResource: "TermsOfUse", withExtension: "md"),
              let source = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        return source.trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: "\n\n")
    }()

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text(verbatim: "Terms of Use")
                        .font(.largeTitle.bold())
                        .accessibilityAddTraits(.isHeader)
                        .accessibilityIdentifier("termsOfUseTitle")
                    if Self.blocks.isEmpty {
                        Link("Read the Terms of Use", destination: TermsOfUse.website)
                    }
                    ForEach(Self.blocks.indices, id: \.self) { index in
                        let block = Self.blocks[index]
                        if block.hasPrefix("## ") {
                            Text(verbatim: String(block.dropFirst(3)))
                                .font(.headline)
                                .accessibilityAddTraits(.isHeader)
                                .padding(.top, 6)
                        } else {
                            Text((try? AttributedString(markdown: block)) ?? AttributedString(block))
                                .font(.body)
                        }
                    }
                }
                .frame(maxWidth: 620, alignment: .leading)
                .padding(24)
                .frame(maxWidth: .infinity)
                .environment(\.locale, Locale(identifier: "en"))
                .environment(\.layoutDirection, .leftToRight)
            }
            Divider()
            Button(action: agree) {
                Text(LocalizedText("同意并继续").localized(in: language))
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity, minHeight: 44)
            }
            .buttonStyle(.borderedProminent)
            .accessibilityIdentifier("acceptTermsButton")
            .frame(maxWidth: 620)
            .padding(.horizontal, 24)
            .padding(.vertical, 12)
        }
        .background(Color(.systemBackground).ignoresSafeArea())
        .environment(\.layoutDirection, language.isRightToLeft ? .rightToLeft : .leftToRight)
        .interactiveDismissDisabled()
    }
}

import SwiftUI

enum DSTheme {
    static let sapphire = Color(red: 0.0, green: 0.48, blue: 1.0)
    static let cyan = Color(red: 0.02, green: 0.71, blue: 0.83)
    static let emerald = Color(red: 0.06, green: 0.73, blue: 0.51)

    static let connectedGradient = LinearGradient(
        colors: [sapphire, cyan, emerald],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
    )

    static let disconnectedGradient = LinearGradient(
        colors: [Color(.systemGray4), Color(.systemGray3)],
        startPoint: .top,
        endPoint: .bottom
    )

    static func latencyColor(_ ms: Int?) -> Color {
        guard let ms else { return .secondary }
        if ms < 0 { return .red }
        if ms < 120 { return emerald }
        if ms < 250 { return .orange }
        return .red
    }
}

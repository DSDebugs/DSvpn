import NetworkExtension
import SwiftUI

struct ConnectionPowerButton: View {
    let status: NEVPNStatus
    private let diameter: CGFloat
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase
    @State private var ringWarmth: Double
    @State private var pulse = false

    init(status: NEVPNStatus, diameter: CGFloat = 86) {
        self.status = status
        self.diameter = diameter
        _ringWarmth = State(initialValue: Self.targetWarmth(for: status))
    }

    private var isDark: Bool { colorScheme == .dark }
    private var isConnecting: Bool { status == .connecting || status == .reasserting }

    var body: some View {
        ZStack {
            // Soft outer ambient halo
            Circle()
                .fill(
                    RadialGradient(
                        colors: [
                            (ringWarmth > 0.5 ? DSTheme.emerald : DSTheme.sapphire)
                                .opacity(isDark ? 0.28 : 0.20),
                            .clear
                        ],
                        center: .center,
                        startRadius: diameter * 0.34,
                        endRadius: diameter * 0.66
                    )
                )
                .frame(width: diameter * 1.28, height: diameter * 1.28)
                .scaleEffect(isConnecting && pulse && !reduceMotion ? 1.07 : 1.0)
                .animation(
                    isConnecting && !reduceMotion
                        ? .easeInOut(duration: 1.1).repeatForever(autoreverses: true)
                        : .easeOut(duration: 0.25),
                    value: pulse
                )

            // Translucent porcelain / emerald glass body
            Circle()
                .fill(
                    ringWarmth > 0.5
                        ? LinearGradient(
                            colors: isDark
                                ? [DSTheme.emerald.opacity(0.28), DSTheme.cyan.opacity(0.14)]
                                : [DSTheme.emerald.opacity(0.18), Color.white.opacity(0.95)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                        : LinearGradient(
                            colors: isDark
                                ? [Color(white: 0.16), Color(white: 0.10)]
                                : [Color.white, Color(red: 0.94, green: 0.96, blue: 1.0)],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                )
                .frame(width: diameter, height: diameter)
                .shadow(
                    color: (ringWarmth > 0.5 ? DSTheme.emerald : DSTheme.sapphire)
                        .opacity(isDark ? 0.32 : 0.20),
                    radius: 14,
                    y: 5
                )

            // Delicate inner specular highlight ring
            Circle()
                .strokeBorder(
                    LinearGradient(
                        colors: [.white.opacity(isDark ? 0.24 : 0.90), .clear],
                        startPoint: .top,
                        endPoint: .bottom
                    ),
                    lineWidth: 1.5
                )
                .frame(width: diameter - 5, height: diameter - 5)

            // Crisp sapphire / emerald outer ring
            Circle()
                .strokeBorder(
                    ringWarmth > 0.5
                        ? LinearGradient(
                            colors: [DSTheme.emerald, DSTheme.cyan],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                        : LinearGradient(
                            colors: [DSTheme.sapphire, DSTheme.cyan.opacity(0.75)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        ),
                    lineWidth: 3.5
                )
                .frame(width: diameter, height: diameter)

            // Sharp power symbol
            Image(systemName: "power")
                .font(.system(size: diameter * 0.36, weight: .medium))
                .foregroundStyle(iconColor)
        }
        .frame(width: diameter * 1.14, height: diameter * 1.14)
        .onAppear {
            ringWarmth = Self.targetWarmth(for: status)
            pulse = isConnecting
        }
        .onChange(of: status) { _, newStatus in
            withAnimation(.easeInOut(duration: 0.35)) {
                ringWarmth = Self.targetWarmth(for: newStatus)
            }
            pulse = (newStatus == .connecting || newStatus == .reasserting) && scenePhase == .active
        }
        .onChange(of: scenePhase) { _, phase in
            pulse = isConnecting && phase == .active
        }
    }

    private var iconColor: Color {
        if ringWarmth > 0.5 {
            return isDark ? DSTheme.emerald : DSTheme.emerald
        }
        return DSTheme.sapphire
    }

    private static func targetWarmth(for status: NEVPNStatus) -> Double {
        if status == .connected || status == .reasserting { return 1 }
        if status == .connecting { return 0.35 }
        return 0
    }
}

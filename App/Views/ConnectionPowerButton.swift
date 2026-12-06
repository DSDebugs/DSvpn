import NetworkExtension
import SwiftUI

struct ConnectionPowerButton: View {
    let status: NEVPNStatus
    private let scale: CGFloat
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase
    @State private var level: CGFloat
    @State private var ringWarmth: Double
    @State private var waves = WaveParameters.random()
    @State private var moving = false
    @State private var animatingConnection = false
    @State private var settleTask: Task<Void, Never>?

    init(status: NEVPNStatus, diameter: CGFloat = 152) {
        self.status = status
        scale = diameter / 140
        let fill = Self.restingFill(for: status)
        _level = State(initialValue: fill.level)
        _ringWarmth = State(initialValue: fill.warmth)
    }

    private var isDark: Bool { colorScheme == .dark }

    var body: some View {
        ZStack {
            // Outer delicate concentric rings
            Circle()
                .stroke(
                    DSTheme.cyan.opacity((isDark ? 0.14 : 0.18) * ringWarmth),
                    lineWidth: 1.5
                )
                .frame(width: 214 * scale, height: 214 * scale)

            Circle()
                .stroke(
                    Color.primary.opacity((isDark ? 0.10 : 0.06) * (1 - ringWarmth)),
                    lineWidth: 1.5
                )
                .frame(width: 196 * scale, height: 196 * scale)

            // Halo ring around button
            ZStack {
                Circle()
                    .stroke(Color.primary.opacity(isDark ? 0.08 : 0.05), lineWidth: 16 * scale)
                    .opacity(1 - ringWarmth)
                Circle()
                    .stroke(
                        LinearGradient(
                            colors: [DSTheme.sapphire.opacity(0.24), DSTheme.emerald.opacity(0.24)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        ),
                        lineWidth: 16 * scale
                    )
                    .opacity(ringWarmth)
            }
            .frame(width: 166 * scale, height: 166 * scale)

            // Main sculpted circular button
            ZStack {
                // Disconnected base: matte dark titanium in Dark Mode, crisp elevated porcelain white in Light Mode
                Circle()
                    .fill(
                        isDark
                            ? LinearGradient(
                                colors: [Color(white: 0.22), Color(white: 0.13)],
                                startPoint: .top,
                                endPoint: .bottom
                            )
                            : LinearGradient(
                                colors: [Color.white, Color(white: 0.94)],
                                startPoint: .top,
                                endPoint: .bottom
                            )
                    )

                // Liquid wave fill when connecting / connected
                TimelineView(.animation(minimumInterval: 1.0 / 30, paused: !moving || reduceMotion || scenePhase != .active)) { timeline in
                    let time = timeline.date.timeIntervalSinceReferenceDate
                    ZStack {
                        WaterWave(
                            level: level,
                            amplitude: waves.amplitude * 0.7,
                            frequency: waves.frequency * 0.85,
                            phase: time * waves.speed * 0.8 + waves.phase + 1.7
                        )
                        .fill(DSTheme.cyan.opacity(0.45))

                        WaterWave(
                            level: level,
                            amplitude: waves.amplitude,
                            frequency: waves.frequency,
                            phase: time * waves.speed + waves.phase
                        )
                        .fill(DSTheme.connectedGradient)
                    }
                }
                .clipShape(Circle())

                // Dark-mode luminous ring overlay when fully connected (sculpted Option 3 look)
                if isDark {
                    Circle()
                        .fill(Color(red: 0.05, green: 0.08, blue: 0.11).opacity(0.72 * ringWarmth))
                        .padding(6 * scale)
                }

                // Crisp metallic/glass top-light specular rim
                Circle()
                    .strokeBorder(
                        LinearGradient(
                            colors: isDark
                                ? [.white.opacity(0.32), .white.opacity(0.05)]
                                : [.white.opacity(0.95), Color.black.opacity(0.06)],
                            startPoint: .top,
                            endPoint: .bottom
                        ),
                        lineWidth: 1.5
                    )
                    .opacity(1 - ringWarmth)

                // Glowing sapphire-emerald rim when connected
                Circle()
                    .strokeBorder(DSTheme.connectedGradient, lineWidth: (isDark ? 4.5 : 2.5) * scale)
                    .opacity(ringWarmth)

                // Power icon: high contrast in both Light and Dark modes
                Image(systemName: "power")
                    .font(.system(size: 52 * scale, weight: .light))
                    .foregroundStyle(powerIconColor)
            }
            .frame(width: 140 * scale, height: 140 * scale)
            .shadow(
                color: DSTheme.sapphire.opacity((isDark ? 0.34 : 0.25) * ringWarmth),
                radius: 24 * scale,
                y: 10 * scale
            )
            .shadow(
                color: Color.black.opacity((isDark ? 0.35 : 0.10) * (1 - ringWarmth)),
                radius: 16 * scale,
                y: 8 * scale
            )
        }
        .frame(width: 218 * scale, height: 218 * scale)
        .onAppear { update(status, animated: false) }
        .onChange(of: status) { _, newStatus in
            let animated = scenePhase == .active && (!Self.isFilled(newStatus) || animatingConnection)
            update(newStatus, animated: animated)
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background || (phase == .active && Self.isFilled(status)) {
                update(status, animated: false)
            }
        }
        .onDisappear { settleTask?.cancel() }
    }

    private var powerIconColor: Color {
        if ringWarmth > 0.5 {
            return isDark ? DSTheme.cyan : .white
        }
        return isDark ? .white.opacity(0.85) : Color(.label).opacity(0.72)
    }

    private static func isFilled(_ status: NEVPNStatus) -> Bool {
        status == .connected || status == .reasserting
    }

    private static func restingFill(for status: NEVPNStatus) -> (level: CGFloat, warmth: Double) {
        if isFilled(status) { return (1.12, 1) }
        if status == .connecting { return (0.14, 0.22) }
        return (-0.12, 0)
    }

    private func update(_ status: NEVPNStatus, animated: Bool) {
        let fill = Self.restingFill(for: status)
        settleTask?.cancel()
        animatingConnection = animated && status == .connecting
        guard animated else {
            var transaction = Transaction(animation: nil)
            transaction.disablesAnimations = true
            withTransaction(transaction) {
                level = fill.level
                ringWarmth = fill.warmth
                moving = false
            }
            return
        }
        if status == .connecting {
            waves = .random()
            moving = true
            withAnimation(reduceMotion ? nil : .easeOut(duration: 0.35)) { level = fill.level }
            withAnimation(.easeOut(duration: 0.35)) { ringWarmth = fill.warmth }
            settleTask = Task { @MainActor in
                try? await Task.sleep(for: .milliseconds(350))
                guard !Task.isCancelled else { return }
                withAnimation(reduceMotion ? nil : .easeInOut(duration: 8)) { level = 0.82 }
                withAnimation(.easeInOut(duration: 8)) { ringWarmth = 0.82 }
            }
        } else {
            moving = true
            withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.75)) { level = fill.level }
            withAnimation(.easeInOut(duration: 0.75)) { ringWarmth = fill.warmth }
            settleTask = Task { @MainActor in
                try? await Task.sleep(for: .milliseconds(800))
                guard !Task.isCancelled else { return }
                moving = false
            }
        }
    }
}

private struct WaveParameters {
    let amplitude: CGFloat
    let frequency: Double
    let speed: Double
    let phase: Double
    static func random() -> Self {
        Self(
            amplitude: .random(in: 0.025...0.05),
            frequency: .random(in: 1.1...1.8),
            speed: .random(in: 1.8...3.2),
            phase: .random(in: 0...(2 * .pi))
        )
    }
}

private struct WaterWave: Shape {
    var level: CGFloat
    let amplitude: CGFloat
    let frequency: Double
    let phase: Double
    var animatableData: CGFloat {
        get { level }
        set { level = newValue }
    }
    func path(in rect: CGRect) -> Path {
        var path = Path()
        let surface = rect.height * (1 - level)
        path.move(to: CGPoint(x: 0, y: rect.maxY))
        for x in stride(from: 0.0, through: Double(rect.width), by: 2) {
            let y = surface + rect.height * amplitude * sin(x / rect.width * 2 * .pi * frequency + phase)
            path.addLine(to: CGPoint(x: x, y: y))
        }
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY))
        path.closeSubpath()
        return path
    }
}

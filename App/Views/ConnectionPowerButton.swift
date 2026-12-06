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
                    DSTheme.emerald.opacity((isDark ? 0.16 : 0.22) * ringWarmth),
                    lineWidth: 1.5
                )
                .frame(width: 204 * scale, height: 204 * scale)

            Circle()
                .stroke(
                    DSTheme.sapphire.opacity((isDark ? 0.16 : 0.14) * (1 - ringWarmth)),
                    lineWidth: 1.5
                )
                .frame(width: 188 * scale, height: 188 * scale)

            // Halo ring around button
            ZStack {
                Circle()
                    .stroke(
                        DSTheme.sapphire.opacity(isDark ? 0.16 : 0.12),
                        lineWidth: 14 * scale
                    )
                    .opacity(1 - ringWarmth)
                Circle()
                    .stroke(
                        LinearGradient(
                            colors: [DSTheme.emerald.opacity(0.28), DSTheme.cyan.opacity(0.24)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        ),
                        lineWidth: 14 * scale
                    )
                    .opacity(ringWarmth)
            }
            .frame(width: 162 * scale, height: 162 * scale)

            // Main sculpted circular button
            ZStack {
                // Disconnected base: matte dark titanium in Dark Mode, crisp elevated porcelain white in Light Mode
                Circle()
                    .fill(
                        isDark
                            ? LinearGradient(
                                colors: [Color(red: 0.12, green: 0.15, blue: 0.20), Color(red: 0.08, green: 0.10, blue: 0.14)],
                                startPoint: .top,
                                endPoint: .bottom
                            )
                            : LinearGradient(
                                colors: [Color.white, Color(red: 0.95, green: 0.97, blue: 1.0)],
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
                        .fill(DSTheme.cyan.opacity(0.42))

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

                // Dark-mode luminous ring overlay when fully connected
                if isDark {
                    Circle()
                        .fill(Color(red: 0.05, green: 0.09, blue: 0.10).opacity(0.70 * ringWarmth))
                        .padding(6 * scale)
                }

                // Crisp sapphire rim when disconnected
                Circle()
                    .strokeBorder(
                        LinearGradient(
                            colors: [DSTheme.sapphire.opacity(isDark ? 0.85 : 0.78), DSTheme.cyan.opacity(isDark ? 0.55 : 0.45)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        ),
                        lineWidth: 4.5 * scale
                    )
                    .opacity(1 - ringWarmth)

                // Glowing emerald-cyan rim when connected
                Circle()
                    .strokeBorder(DSTheme.connectedGradient, lineWidth: (isDark ? 5.0 : 3.5) * scale)
                    .opacity(ringWarmth)

                // Power icon: high contrast in both Light and Dark modes
                Image(systemName: "power")
                    .font(.system(size: 50 * scale, weight: .regular))
                    .foregroundStyle(powerIconColor)
            }
            .frame(width: 138 * scale, height: 138 * scale)
            .shadow(
                color: DSTheme.emerald.opacity((isDark ? 0.36 : 0.28) * ringWarmth),
                radius: 24 * scale,
                y: 8 * scale
            )
            .shadow(
                color: DSTheme.sapphire.opacity((isDark ? 0.24 : 0.16) * (1 - ringWarmth)),
                radius: 18 * scale,
                y: 6 * scale
            )
        }
        .frame(width: 208 * scale, height: 208 * scale)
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
            return isDark ? DSTheme.emerald : .white
        }
        return isDark ? DSTheme.sapphire.opacity(0.95) : DSTheme.sapphire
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

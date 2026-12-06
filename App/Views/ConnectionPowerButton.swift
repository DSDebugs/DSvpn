import NetworkExtension
import SwiftUI

struct ConnectionPowerButton: View {
    let status: NEVPNStatus
    private let scale: CGFloat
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

    var body: some View {
        ZStack {
            // Subtle concentric ripple rings
            Circle()
                .stroke(DSTheme.sapphire.opacity(0.06 * ringWarmth), lineWidth: 1.5)
                .frame(width: 210 * scale, height: 210 * scale)
            Circle()
                .stroke(Color.secondary.opacity(0.08 * (1 - ringWarmth)), lineWidth: 1.5)
                .frame(width: 196 * scale, height: 196 * scale)

            ZStack {
                Circle().stroke(Color.secondary.opacity(0.07), lineWidth: 18 * scale).opacity(1 - ringWarmth)
                Circle().stroke(DSTheme.cyan.opacity(0.14), lineWidth: 18 * scale).opacity(ringWarmth)
            }
            .frame(width: 164 * scale, height: 164 * scale)

            ZStack {
                Circle().fill(DSTheme.disconnectedGradient)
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

                Image(systemName: "power")
                    .font(.system(size: 54 * scale, weight: .light))
                    .foregroundStyle(.white)
            }
            .frame(width: 140 * scale, height: 140 * scale)
            .shadow(color: DSTheme.sapphire.opacity(0.28 * ringWarmth), radius: 22 * scale, y: 10 * scale)
            .shadow(color: Color.black.opacity(0.08 * (1 - ringWarmth)), radius: 16 * scale, y: 8 * scale)
        }
        .frame(width: 214 * scale, height: 214 * scale)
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

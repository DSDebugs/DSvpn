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
    static let orange = Color(red: 1, green: 0.38, blue: 0.08)
    private var orange: Color { Self.orange }

    init(status: NEVPNStatus, diameter: CGFloat = 116) {
        self.status = status
        scale = diameter / 140
        let fill = Self.restingFill(for: status)
        _level = State(initialValue: fill.level)
        _ringWarmth = State(initialValue: fill.warmth)
    }

    var body: some View {
        ZStack {
            ZStack {
                Circle().stroke(Color.secondary.opacity(0.07), lineWidth: 18 * scale).opacity(1 - ringWarmth)
                Circle().stroke(orange.opacity(0.1), lineWidth: 18 * scale).opacity(ringWarmth)
            }.frame(width: 164 * scale, height: 164 * scale)
            ZStack {
                Circle().fill(Color(.systemGray3))
                TimelineView(.animation(minimumInterval: 1.0 / 30, paused: !moving || reduceMotion || scenePhase != .active)) { timeline in
                    let time = timeline.date.timeIntervalSinceReferenceDate
                    ZStack {
                        WaterWave(level: level, amplitude: waves.amplitude * 0.7, frequency: waves.frequency * 0.85,
                            phase: time * waves.speed * 0.8 + waves.phase + 1.7)
                            .fill(orange.opacity(0.45))
                        WaterWave(level: level, amplitude: waves.amplitude, frequency: waves.frequency,
                            phase: time * waves.speed + waves.phase)
                            .fill(LinearGradient(colors: [Color(red: 1, green: 0.58, blue: 0.18), orange], startPoint: .topLeading, endPoint: .bottomTrailing))
                    }
                }.clipShape(Circle())
                Image(systemName: "power").font(.system(size: 55 * scale, weight: .light)).foregroundStyle(.white)
            }.frame(width: 140 * scale, height: 140 * scale)
                .shadow(color: orange.opacity(0.23 * ringWarmth), radius: 18 * scale, y: 9 * scale)
                .shadow(color: Color.black.opacity(0.07 * (1 - ringWarmth)), radius: 18 * scale, y: 9 * scale)
        }.frame(width: 182 * scale, height: 182 * scale).padding(.vertical, 4 * scale)
            .onAppear { update(status, animated: false) }
            .onChange(of: status) { newStatus in
                // A restored tunnel is already full. Only a connection started on screen finishes with a rising wave.
                let animated = scenePhase == .active && (!Self.isFilled(newStatus) || animatingConnection)
                update(newStatus, animated: animated)
            }
            .onChange(of: scenePhase) { phase in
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
        if status == .connecting { return (0.12, 0.18) }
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
            waves = .random(); moving = true
            // Reveal the first wave promptly even when tunnel setup takes less than a second,
            // then rise slowly until the system confirms success or failure.
            withAnimation(reduceMotion ? nil : .easeOut(duration: 0.35)) { level = fill.level }
            withAnimation(.easeOut(duration: 0.35)) { ringWarmth = fill.warmth }
            settleTask = Task { @MainActor in
                try? await Task.sleep(nanoseconds: 350_000_000)
                guard !Task.isCancelled else { return }
                withAnimation(reduceMotion ? nil : .easeInOut(duration: 8)) { level = 0.82 }
                withAnimation(.easeInOut(duration: 8)) { ringWarmth = 0.82 }
            }
        } else {
            moving = true
            withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.75)) { level = fill.level }
            // Fade both the pale ring and glow, starting as soon as connecting/disconnecting begins.
            withAnimation(.easeInOut(duration: 0.75)) { ringWarmth = fill.warmth }
            settleTask = Task { @MainActor in
                try? await Task.sleep(nanoseconds: 800_000_000)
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
        Self(amplitude: .random(in: 0.025...0.05), frequency: .random(in: 1.1...1.8),
            speed: .random(in: 1.8...3.2), phase: .random(in: 0...(2 * .pi)))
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

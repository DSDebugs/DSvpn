import Foundation

/// Coordinates foreground WARP endpoint screening & exit-location verification using the pure-Rust
/// BoringTun + smoltcp engine (`FastHandshakeScreener` + `RustWARPProbeBridge`), with zero Go/Clash dependencies.
actor AppProbeCore {
    static let shared = AppProbeCore()
    private var busy = false

    func use<T>(_ work: () async throws -> T) async throws -> T {
        while busy { try await Task.sleep(nanoseconds: 150_000_000) }
        try Task.checkCancellation()
        busy = true
        defer { busy = false }
        return try await work()
    }
}

enum EndpointProbe {
    struct BudgetReached: Error {}
    private static var now: TimeInterval { ProcessInfo.processInfo.systemUptime }

    static func run(journal: OptimizationJournal, account: WARPAccount, settings: UserSettings,
                    progress: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> [ProbeResult] {
        try await AppProbeCore.shared.use { try await scan(journal: journal, account: account, settings: settings, progress: progress) }
    }

    private static func scan(journal: OptimizationJournal, account: WARPAccount, settings: UserSettings,
        progress: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> [ProbeResult] {
        let tier = settings.strength
        let deadline = now + Double(tier.budgetSeconds)
        var state = await journal.snapshot()
        let targetCount = tier.desiredResults
        Diagnostics.record("selection protocol=\(account.kind.rawValue) tier=\(tier.rawValue) candidates=\(state.candidates.count) cursor=\(state.cursor) engine=rust-pure", process: "probe")
        var waves = 0
        while state.completed.count < targetCount {
            try Task.checkCancellation()
            let remaining = state.candidates.dropFirst(state.cursor)
            if state.pending.isEmpty && remaining.isEmpty { break }
            do {
                guard now < deadline else { throw BudgetReached() }
                if state.pending.isEmpty || (waves == 1 && state.pending.count < targetCount && !remaining.isEmpty) {
                    let udpBatchSize = min(64, remaining.count)
                    let nodes = Array(remaining.prefix(udpBatchSize))
                    let fraction = Double(state.cursor) / Double(state.candidates.count)
                    await progress(.progress(.init(stage: .screening,
                        fraction: 0.38 + 0.32 * fraction,
                        title: "极速 UDP 握手初筛", detail: "Rust 引擎并发筛选 \(nodes.count) 个候选节点",
                        substep: state.cursor + nodes.count, substepTotal: state.candidates.count, substepLabel: "候选节点")))
                    let waveStart = now
                    let udpMatches = try await FastHandshakeScreener.screen(
                        endpoints: nodes,
                        account: account,
                        timeout: min(1.8, max(0.9, deadline - now)),
                        maxWinners: max(targetCount * 2, 12)
                    )
                    try Task.checkCancellation()
                    let passed = udpMatches.map(\.endpoint)
                    let ms = Int((now - waveStart) * 1000)
                    Diagnostics.record("Rust UDP wave tested=\(nodes.count) passed=\(passed.count) best=\(udpMatches.first?.rttMS ?? -1)ms elapsed=\(ms)ms", process: "probe")
                    try await journal.advance(waveSize: nodes.count, passed: passed)
                    waves += 1
                } else {
                    let needed = max(1, targetCount - state.completed.count)
                    let batchSize = min(6, max(needed * 2, 4), state.pending.count)
                    let batch = Array(state.pending.prefix(batchSize))
                    let baseCount = state.completed.count
                    try await withRustBridges(batch, account: account) { bridges in
                        try await withThrowingTaskGroup(of: Bool.self) { group in
                            for (offset, endpoint) in batch.enumerated() {
                                let (bridge, port) = bridges[offset]
                                group.addTask {
                                    try await retest(endpoint, bridge: bridge, port: port, settings: settings, deadline: deadline, count: baseCount + offset,
                                        targetCount: targetCount, journal: journal, progress: progress)
                                }
                            }
                            for try await _ in group {}
                        }
                    }
                }
                state = await journal.snapshot()
            } catch is BudgetReached {
                try Task.checkCancellation()
                state = await journal.snapshot()
                guard !state.completed.isEmpty else {
                    throw BudgetReached()
                }
                break
            }
        }
        return state.completed
    }

    private static func retest(_ endpoint: WARPEndpoint, bridge: RustWARPProbeBridge, port: UInt16, settings: UserSettings, deadline: TimeInterval, count: Int,
        targetCount: Int, journal: OptimizationJournal,
        progress: @Sendable (PreparationUpdate) async -> Void) async throws -> Bool {
        let tier = settings.strength
        let observedLocation = LockedBox<ConnectionLocation?>(nil)
        let verifiedResult = try await verify(endpoint: endpoint, tier: tier, configured: Double(settings.probeTimeout), deadline: deadline) { round, timeout in
            let fraction = (Double(count) + Double(round) / Double(tier.minimumRounds)) / Double(targetCount)
            await progress(.progress(.init(stage: .retesting,
                fraction: 0.55 + 0.39 * fraction,
                title: "验证 WARP 出口",
                detail: "\(endpoint.address) · \(count)/\(targetCount)",
                substep: round, substepTotal: tier.minimumRounds, substepLabel: "出口验证")))
            let outcome = try await NodeQualityProbe(port: port, handshakeOnly: false).runWithLocation(timeout: timeout)
            if let loc = outcome.location { observedLocation.set(loc) }
            return outcome.latencyMS
        }
        var result = verifiedResult
        if let loc = observedLocation.get() {
            result?.exitCountry = loc.country
            result?.exitColo = loc.colo
            result?.exitIP = loc.ip
        }
        try Task.checkCancellation()
        try await journal.finish(result, endpoint: endpoint)
        let suffix = result == nil ? " (\(bridge.diagnosticSummary))" : ""
        Diagnostics.record("trace \(endpoint.id) verified=\(result?.successes.count ?? 0)/\(tier.minimumRounds)\(suffix)", process: "probe")
        if let result { await progress(.sample(result)) }
        return result != nil
    }

    static func measureLatency(nodes: [WARPEndpoint], account: WARPAccount, settings: UserSettings,
                               started: @escaping @Sendable ([WARPEndpoint]) async -> Void,
                               measured: @escaping @Sendable (WARPEndpoint, Int, ConnectionLocation?) async throws -> Void) async throws {
        try await AppProbeCore.shared.use {
            try await measure(nodes: nodes, account: account, settings: settings, started: started, measured: measured)
        }
    }

    private static func measure(nodes: [WARPEndpoint], account: WARPAccount, settings: UserSettings,
        started: @escaping @Sendable ([WARPEndpoint]) async -> Void,
        measured: @escaping @Sendable (WARPEndpoint, Int, ConnectionLocation?) async throws -> Void) async throws {
        let workers = 6
        for offset in stride(from: 0, to: nodes.count, by: workers) {
            try Task.checkCancellation()
            let wave = Array(nodes.dropFirst(offset).prefix(workers))
            await started(wave)
            try await withRustBridges(wave, account: account) { bridges in
                try await withThrowingTaskGroup(of: (WARPEndpoint, Int, ConnectionLocation?).self) { group in
                    for (endpoint, (_, port)) in zip(wave, bridges) {
                        group.addTask {
                            var outcome = try? await NodeQualityProbe(port: port, handshakeOnly: false).runWithLocation(timeout: Double(settings.probeTimeout))
                            if outcome == nil {
                                try Task.checkCancellation()
                                try? await Task.sleep(nanoseconds: 150_000_000)
                                outcome = try? await NodeQualityProbe(port: port, handshakeOnly: false).runWithLocation(timeout: Double(settings.probeTimeout))
                            }
                            try Task.checkCancellation()
                            return (endpoint, outcome.map { Int($0.latencyMS) } ?? -1, outcome?.location)
                        }
                    }
                    for try await (endpoint, delay, location) in group { try await measured(endpoint, delay, location) }
                }
            }
        }
    }

    private static func withRustBridges<T>(_ nodes: [WARPEndpoint], account: WARPAccount,
        body: ([(RustWARPProbeBridge, UInt16)]) async throws -> T) async throws -> T {
        var pairs: [(RustWARPProbeBridge, UInt16)] = []
        pairs.reserveCapacity(nodes.count)
        defer { pairs.forEach { $0.0.close() } }
        for node in nodes {
            let pair = try await RustWARPProbeBridge.start(endpoint: node, account: account)
            pairs.append(pair)
        }
        return try await body(pairs)
    }

    struct Handshake {
        let index: Int
        let elapsed: Int32
        let retried: Bool
    }

    static func handshake(index: Int, kind: WARPProtocol, configured: TimeInterval, deadline: TimeInterval,
                          probe: (TimeInterval) async throws -> Int32) async throws -> Handshake? {
        try Task.checkCancellation()
        let remaining = deadline - now
        guard remaining > 0 else { throw BudgetReached() }
        do {
            let latency = try await probe(min(remaining, configured))
            guard now < deadline else { throw BudgetReached() }
            return Handshake(index: index, elapsed: latency, retried: false)
        } catch {
            try Task.checkCancellation()
            guard now < deadline, !(error is BudgetReached) else { throw BudgetReached() }
            guard NodeQualityProbe.transient(error) else { return nil }
            guard remaining >= configured else { throw BudgetReached() }
            return nil
        }
    }

    static func verify(endpoint: WARPEndpoint, tier: UserSettings.Strength, configured: TimeInterval, deadline: TimeInterval,
                       clock: () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
                       pause: (TimeInterval) async throws -> Void = { try await Task.sleep(nanoseconds: UInt64($0 * 1e9)) },
                       probe: (Int, TimeInterval) async throws -> Int32) async throws -> ProbeResult? {
        let rounds = tier.minimumRounds
        let cap = min(min(configured, 3.5), Double(tier.budgetSeconds - 2) / Double(rounds + 1))
        var confirmAt: TimeInterval?
        var samples: [Int32] = []
        var successes = 0
        for round in 1...rounds {
            try Task.checkCancellation()
            if round == rounds, let confirmAt {
                guard confirmAt < deadline else { throw BudgetReached() }
                let wait = confirmAt - clock()
                if wait > 0 { try await pause(wait) }
            }
            let remaining = deadline - clock()
            guard remaining > 0 else { throw BudgetReached() }
            let value: Int32
            do { value = try await probe(round, min(cap, remaining)) }
            catch { try Task.checkCancellation(); value = -1 }
            try Task.checkCancellation()
            guard clock() < deadline, remaining >= cap || value > 0 else { throw BudgetReached() }
            samples.append(value)
            if value > 0 {
                successes += 1
                if round == 1 { confirmAt = clock() + 2.0 }
            }
            let left = rounds - round
            if successes + left < 2 { return nil }
        }
        guard successes >= 2, (samples.last ?? -1) > 0 else { return nil }
        return ProbeResult(endpoint: endpoint, samples: samples, testedAt: Date(), qualityVersion: 4)
    }
}

private final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T

    init(_ value: T) { self.value = value }

    func get() -> T {
        lock.lock()
        defer { lock.unlock() }
        return value
    }

    func set(_ newValue: T) {
        lock.lock()
        value = newValue
        lock.unlock()
    }
}

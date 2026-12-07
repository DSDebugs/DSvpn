import Clash
import Foundation

/// The app's probe listeners and temporary proxy share one process-global Mihomo service.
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
        let deadline = now + Double(tier.budgetSeconds - (account.kind == .masque ? 1 : 0))
        let platform = CorePlatform(isExtension: false)
        try platform.prepare(family: settings.addressFamily)
        defer { platform.shutdown() }
        try CoreRuntime.setup(isExtension: false, family: settings.addressFamily, mtu: settings.effectiveMTU)
        var state = await journal.snapshot()
        let scansOuter = state.scansOuter
        let chained = account.kind == .wwarp
        let targetCount = scansOuter ? 2 : tier.desiredResults
        Diagnostics.record("selection protocol=\(account.kind.rawValue) outer=\(scansOuter) tier=\(tier.rawValue) candidates=\(state.candidates.count) cursor=\(state.cursor) tun=false", process: "probe")
        var waves = 0
        while state.completed.count < targetCount {
            try Task.checkCancellation()
            let remaining = state.candidates.dropFirst(state.cursor)
            if state.pending.isEmpty && remaining.isEmpty { break }
            do {
                guard now < deadline else { throw BudgetReached() }
                if chained {
                    try await probeChainWave(state, account: account, settings: settings, platform: platform, deadline: deadline, progress: progress, journal: journal)
                } else if state.pending.isEmpty || (account.kind != .masque && waves == 1 && !remaining.isEmpty) {
                    let nodes = Array(remaining.prefix(tier.workers))
                    let fraction = Double(state.cursor) / Double(state.candidates.count)
                    await progress(.progress(.init(stage: scansOuter ? .outerScreening : .screening,
                        fraction: scansOuter ? 0.28 + 0.035 * fraction : 0.38 + 0.40 * fraction,
                        title: scansOuter ? "外层握手筛选" : "并发握手筛选", detail: "通过候选节点建立 TLS 连接",
                        substep: state.cursor + nodes.count, substepTotal: state.candidates.count, substepLabel: "候选节点")))
                    let passed = try await withListeners(nodes, account: account, settings: settings, platform: platform, coarse: true) { ports in
                        try await screen(nodes: nodes, ports: ports, timeout: Double(settings.probeTimeout), deadline: deadline)
                    }
                    try Task.checkCancellation()
                    try await journal.advance(waveSize: nodes.count, passed: passed)
                    Diagnostics.record("TLS wave tested=\(nodes.count) passed=\(passed.count)", process: "probe")
                    waves += 1
                } else {
                    let endpoint = state.pending[0]
                    let count = state.completed.count
                    try await withListeners([endpoint], account: account, settings: settings, platform: platform, coarse: false) { ports in
                        _ = try await retest(endpoint, port: ports[0], settings: settings, deadline: deadline, count: count,
                            targetCount: targetCount, scansOuter: scansOuter, journal: journal, progress: progress)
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

    private static func probeChainWave(_ state: OptimizationCheckpoint, account: WARPAccount, settings: UserSettings,
        platform: CorePlatform, deadline: TimeInterval, progress: @escaping @Sendable (PreparationUpdate) async -> Void,
        journal: OptimizationJournal) async throws {
        // Keep verified carriers reachable across several inner candidates. Probe the shared identity serially.
        let nodes = Array((state.pending + state.candidates.dropFirst(state.cursor).prefix(6)).prefix(6))
        let target = settings.strength.desiredResults
        try await withListeners(nodes, account: account, settings: settings, platform: platform, coarse: false) { ports in
            var completed = state.completed.count
            for (index, endpoint) in nodes.enumerated() {
                try Task.checkCancellation()
                if completed >= target { break }
                if index >= state.pending.count {
                    let cursor = state.cursor + index - state.pending.count
                    let fraction = Double(cursor) / Double(state.candidates.count)
                    await progress(.progress(.init(stage: .screening, fraction: 0.38 + 0.40 * fraction,
                        title: "内层握手筛选", detail: "通过候选节点建立 TLS 连接",
                        substep: cursor + 1, substepTotal: state.candidates.count, substepLabel: "候选节点")))
                    let screened = try await handshake(index: index, kind: .wwarp, configured: Double(settings.probeTimeout), deadline: deadline) { timeout in
                        try await NodeQualityProbe(port: ports[index], handshakeOnly: true).run(timeout: timeout)
                    }
                    try Task.checkCancellation()
                    try await journal.advance(waveSize: 1, passed: screened == nil ? [] : [endpoint])
                    if screened == nil { continue }
                }
                if try await retest(endpoint, port: ports[index], settings: settings, deadline: deadline, count: completed,
                    targetCount: target, scansOuter: false, journal: journal, progress: progress) { completed += 1 }
            }
        }
    }

    private static func retest(_ endpoint: WARPEndpoint, port: UInt16, settings: UserSettings, deadline: TimeInterval, count: Int,
        targetCount: Int, scansOuter: Bool, journal: OptimizationJournal,
        progress: @Sendable (PreparationUpdate) async -> Void) async throws -> Bool {
        let tier = settings.strength
        let observedLocation = LockedBox<ConnectionLocation?>(nil)
        let verifiedResult = try await verify(endpoint: endpoint, tier: tier, configured: Double(settings.probeTimeout), deadline: deadline) { round, timeout in
            let fraction = (Double(count) + Double(round) / Double(tier.minimumRounds)) / Double(targetCount)
            let chained = endpoint.kind == .wwarp
            let path = chained ? endpoint.name : endpoint.address
            await progress(.progress(.init(stage: scansOuter ? .outerRetesting : .retesting,
                fraction: scansOuter ? 0.315 + 0.04 * fraction : 0.55 + 0.39 * fraction,
                title: scansOuter ? "验证外层 WARP 出口" : chained ? "验证双层 WARP 出口" : "验证 WARP 出口",
                detail: "\(path) · \(count)/\(targetCount)",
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
        try await journal.finish(result)
        Diagnostics.record("trace \(endpoint.id) verified=\(result?.successes.count ?? 0)/\(tier.minimumRounds)", process: "probe")
        if !scansOuter, let result { await progress(.sample(result)) }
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
        let platform = CorePlatform(isExtension: false)
        try platform.prepare(family: settings.addressFamily)
        defer { platform.shutdown() }
        try CoreRuntime.setup(isExtension: false, family: settings.addressFamily, mtu: settings.effectiveMTU)
        let workers = account.kind == .wwarp ? 1 : 4
        for offset in stride(from: 0, to: nodes.count, by: workers) {
            try Task.checkCancellation()
            let wave = Array(nodes.dropFirst(offset).prefix(workers))
            await started(wave)
            try await withListeners(wave, account: account, settings: settings, platform: platform, coarse: false) { ports in
                try await withThrowingTaskGroup(of: (WARPEndpoint, Int, ConnectionLocation?).self) { group in
                    for (endpoint, port) in zip(wave, ports) {
                        group.addTask {
                            let outcome = try? await NodeQualityProbe(port: port, handshakeOnly: false).runWithLocation(timeout: Double(settings.probeTimeout))
                            try Task.checkCancellation()
                            return (endpoint, outcome.map { Int($0.latencyMS) } ?? -1, outcome?.location)
                        }
                    }
                    for try await (endpoint, delay, location) in group { try await measured(endpoint, delay, location) }
                }
            }
        }
    }

    private static func withListeners<T>(_ nodes: [WARPEndpoint], account: WARPAccount, settings: UserSettings,
        platform: CorePlatform, coarse: Bool, body: ([UInt16]) async throws -> T) async throws -> T {
        let reserved = try nodes.map { _ in try ProbePort() }
        let ports = reserved.map(\.number)
        let content = try WARPConfiguration.render(endpoints: nodes, selected: nodes[0], account: account, tunnel: false,
            family: settings.addressFamily, settings: settings, probePorts: ports, coarse: coarse)
        var error: NSError?
        guard let service = ClashNewService(platform, &error) else { throw error ?? WARPError.message("测速内核创建失败") }
        defer { try? service.close() }
        reserved.forEach { $0.release() }
        try service.start(content)
        return try await body(ports)
    }

    struct Handshake {
        let index: Int
        let elapsed: Int32
        let retried: Bool
    }
    private static func screen(nodes: [WARPEndpoint], ports: [UInt16], timeout: TimeInterval,
                               deadline: TimeInterval) async throws -> [WARPEndpoint] {
        try await withThrowingTaskGroup(of: Handshake?.self) { group in
            for (i, node) in nodes.enumerated() {
                group.addTask {
                    try await handshake(index: i, kind: node.kind, configured: timeout, deadline: deadline) { timeout in
                        try await NodeQualityProbe(port: ports[i], handshakeOnly: true).run(timeout: timeout)
                    }
                }
            }
            var passed: [Handshake] = []
            for try await result in group { if let result { passed.append(result) } }
            return passed.sorted {
                if $0.retried != $1.retried { return !$0.retried }
                return ($0.elapsed, $0.index) < ($1.elapsed, $1.index)
            }.map { nodes[$0.index] }
        }
    }
    static func handshake(index: Int, kind: WARPProtocol, configured: TimeInterval, deadline: TimeInterval,
                          probe: (TimeInterval) async throws -> Int32) async throws -> Handshake? {
        let cap = kind == .masque ? min(5, configured) : configured
        var retry = false
        while true {
            try Task.checkCancellation()
            let remaining = deadline - now
            guard remaining > 0, !retry || remaining >= 1 else { throw BudgetReached() }
            do {
                let latency = try await probe(min(remaining, cap))
                guard now < deadline else { throw BudgetReached() }
                return Handshake(index: index, elapsed: latency, retried: retry)
            } catch {
                try Task.checkCancellation()
                guard now < deadline, !(error is BudgetReached) else { throw BudgetReached() }
                guard NodeQualityProbe.transient(error) else { return nil }
                if kind == .masque && !retry { retry = true; continue }
                guard remaining >= cap else { throw BudgetReached() }
                return nil
            }
        }
    }
    static func verify(endpoint: WARPEndpoint, tier: UserSettings.Strength, configured: TimeInterval, deadline: TimeInterval,
                       clock: () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
                       pause: (TimeInterval) async throws -> Void = { try await Task.sleep(nanoseconds: UInt64($0 * 1e9)) },
                       probe: (Int, TimeInterval) async throws -> Int32) async throws -> ProbeResult? {
        let rounds = tier.minimumRounds
        let cap = min(configured, Double(tier.budgetSeconds - 2) / Double(rounds + 1))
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
                if confirmAt == nil { confirmAt = clock() + 2 }
            }
            if successes + rounds - round < 2 { return nil }
        }
        let result = ProbeResult(endpoint: endpoint, samples: samples, testedAt: Date(), qualityVersion: 4)
        return result.passedTraceVerification ? result : nil
    }
}

private final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T

    init(_ value: T) { self.value = value }
    func set(_ newValue: T) { lock.lock(); defer { lock.unlock() }; value = newValue }
    func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
}

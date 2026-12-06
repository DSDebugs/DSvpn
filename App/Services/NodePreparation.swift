import Foundation

enum PreparationUpdate: Sendable {
    case status(LocalizedText)
    case progress(PreparationProgress)
    case sample(ProbeResult)
}

struct PreparedNodes: Sendable {
    let cache: NodeCache
    let reusedCache: Bool
}

protocol NodeOptimizing: Sendable {
    func optimize(account: WARPAccount, previous: NodeCache?,
        progress: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> [ProbeResult]
    func optimize(account: WARPAccount, previous: NodeCache?, steps: [PreparationProgress.Stage],
        progress: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> [ProbeResult]
}
extension NodeOptimizing {
    func optimize(account: WARPAccount, previous: NodeCache?, steps: [PreparationProgress.Stage],
        progress: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> [ProbeResult] {
        try await optimize(account: account, previous: previous, progress: progress)
    }
}

actor MihomoOptimizer: NodeOptimizing {
    private let checkpoints: any OptimizationCheckpointStoring
    private let userInitiated: Bool
    let configuration: UserSettings
    init(family: IPAddressFamily = .ipv4, settings: UserSettings? = nil,
        checkpoints: any OptimizationCheckpointStoring = OptimizationCheckpointStore(), userInitiated: Bool = false) {
        var value = settings ?? UserSettings(); value.addressFamily = family; configuration = value
        self.checkpoints = checkpoints
        self.userInitiated = userInitiated
    }
    func optimize(account: WARPAccount, previous: NodeCache?,
        progress: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> [ProbeResult] {
        try await optimize(account: account, previous: previous, steps: PreparationProgress.plan(existing: account), progress: progress)
    }
    func optimize(account: WARPAccount, previous: NodeCache?, steps: [PreparationProgress.Stage],
        progress: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> [ProbeResult] {
        let config = configuration.forProtocol(account.kind).connectionSettings
        let saved = try checkpoints.load(for: config)
        var initial: OptimizationCheckpoint
        if let saved, saved.isValid(account: account, settings: config, now: Date()) {
            initial = saved
        } else {
            initial = try makeCheckpoint(account: account, settings: config, previous: previous)
            try checkpoints.save(initial)
            Diagnostics.record("optimization started id=\(initial.id) candidates=\(initial.candidates.count)", process: "app")
        }
        initial.progress.steps = initial.progress.steps ?? steps
        try checkpoints.save(initial)
        if initial.scansOuter, let layers = config.activeLayers, let carrier = account.outer?.identity {
            let outer = carrier.identity(for: layers.outer)
            let journal = OptimizationJournal(initial, store: checkpoints)
            await journal.publish(.progress(initial.progress), to: progress)
            let measured = try await EndpointProbe.run(journal: journal, account: outer, settings: config.forProtocol(outer.kind),
                progress: { await journal.publish($0, to: progress) })
            try Task.checkCancellation()
            guard !measured.isEmpty else {
                try checkpoints.remove(for: config)
                throw WARPError.message("没有外层节点通过 WARP 出口验证。")
            }
            let carriers = measured.sorted(by: ProbeResult.isBetter).map(\.endpoint)
            let hints = NodeCacheStore().optimizationHints(for: account, family: .ipv4, strength: config.strength,
                previous: previous, layers: layers)
            let adjacent = compatibleHistory(account: account, settings: config, layers: layers)
            let candidates = EndpointCatalog.chainedCandidates(inner: account.identity(for: layers.inner), carriers: carriers,
                layers: layers, history: hints, strength: config.strength, preferred: adjacent.map(\.innerEndpoint))
            initial = OptimizationCheckpoint(account: account, settings: config, candidates: candidates, now: initial.startedAt,
                userInitiated: initial.userInitiated == true)
            initial.progress.steps = steps
            // The replacement only happens after the outer measurements and inner candidate list are ready.
            try checkpoints.save(initial)
            Diagnostics.record("chain outer verified=\(carriers.count) inner candidates=\(candidates.count)", process: "app")
        }
        let journal = OptimizationJournal(initial, store: checkpoints)
        let publish: @Sendable (PreparationUpdate) async -> Void = { await journal.publish($0, to: progress) }
        await publish(.progress(initial.progress))
        for result in initial.completed { await publish(.sample(result)) }
        let measured = try await EndpointProbe.run(journal: journal, account: account, settings: config, progress: publish)
        guard config.activeLayers == nil, !measured.isEmpty, let previous, previous.schema == 5,
              previous.isValid(for: account, now: Date(), family: config.addressFamily, settings: config) else { return measured }
        let state = await journal.snapshot()
        let seen = Set(state.candidates.prefix(state.cursor).map(\.id))
        let history = previous.results.filter {
            !seen.contains($0.endpoint.id) && $0.qualifies(settings: config)
                && NodeCache.isRecentHistory($0, now: Date())
                && (config.cacheNeverExpires || Date() < config.cacheExpiry(from: $0.testedAt))
        }
        return Array((measured + history).sorted(by: ProbeResult.isBetter).prefix(config.strength.cacheSize))

    }

    private func makeCheckpoint(account: WARPAccount, settings: UserSettings, previous: NodeCache?) throws -> OptimizationCheckpoint {
        let history = NodeCacheStore()
        let hints = history.optimizationHints(for: account, family: settings.addressFamily, strength: settings.strength,
            previous: previous, layers: settings.activeLayers)
        if let layers = settings.activeLayers {
            guard let outer = account.outer?.identity, account.isRegistered else {
                throw WARPError.message("WARP-in-WARP 需要两个独立的有效注册身份。")
            }
            let sharedCarriers = compatibleHistory(account: account, settings: settings, layers: layers)
            let identity = outer.identity(for: layers.outer)
            let candidates = EndpointCatalog.candidates(account: identity,
                history: (hints + sharedCarriers).map(\.transportEndpoint), strength: settings.strength,
                preferred: identity.endpoints + WARPEndpoint.fixtures(for: identity.kind))
            return OptimizationCheckpoint(account: account, settings: settings, candidates: candidates,
                userInitiated: userInitiated, scansOuter: true)
        }
        let candidates = EndpointCatalog.candidates(account: account, history: hints,
            family: settings.addressFamily, strength: settings.strength)
        return OptimizationCheckpoint(account: account, settings: settings, candidates: candidates, userInitiated: userInitiated)
    }

    private func compatibleHistory(account: WARPAccount, settings: UserSettings, layers: WARPLayers) -> [WARPEndpoint] {
        let adjacent = WARPLayers(inner: layers.inner == .wg ? .awg : .wg, outer: layers.outer)
        return NodeCacheStore().optimizationHints(for: account, family: .ipv4, strength: settings.strength, previous: nil, layers: adjacent)
    }
}

struct NodePreparation: Sendable {
    let accounts: any AccountStoring
    let caches: any NodeCacheStoring
    let registration: any WARPRegistering
    let optimizer: any NodeOptimizing
    var family: IPAddressFamily = .ipv4
    var settings: UserSettings? = nil
    var checkpoints: (any OptimizationCheckpointStoring)? = nil
    var now: @Sendable () -> Date = { Date() }

    func prepare(kind: WARPProtocol, force: Bool = false,
        progress sink: @escaping @Sendable (PreparationUpdate) async -> Void) async throws -> PreparedNodes {
        let started = Date()
        try Task.checkCancellation()
        var preferences = try (settings ?? UserSettings()).validated().forProtocol(kind)
        preferences.addressFamily = family
        let config = preferences.connectionSettings
        let family = config.addressFamily
        let existing = try accounts.load(kind)
        let previous = try caches.load(for: config)
        if force { try checkpoints?.remove(for: config) }
        let saved = try checkpoints?.load(for: config)
        let pending = !force && existing.map { account in saved?.isValid(account: account, settings: config, now: now()) == true } == true ? saved : nil
        let steps = pending?.progress.steps ?? PreparationProgress.plan(existing: existing, kind: kind)
        let progress: @Sendable (PreparationUpdate) async -> Void = { update in
            if case .progress(var value) = update { value.steps = steps; await sink(.progress(value)) }
            else { await sink(update) }
        }
        let validCache = existing.flatMap { account in previous.flatMap { $0.isValid(for: account, now: now(), family: family, settings: config) ? $0 : nil } }
        // A kill after cache.save but before checkpoint deletion must not refresh the cache timestamp.
        if !force, let previous = validCache,
           pending == nil || previous.createdAt >= pending!.startedAt || config.cacheNeverExpires && pending?.userInitiated != true {
            try checkpoints?.remove(for: config)
            await progress(.progress(.init(stage: .ready, fraction: 1, title: "连接已就绪", detail: "已恢复有效缓存，无需重复注册或优选")))
            return PreparedNodes(cache: previous, reusedCache: true)
        }
        if let pending { await progress(.progress(pending.progress)) }
        else { await progress(.progress(.init(stage: .checking, fraction: 0.02, title: "检查注册与缓存", detail: "\(kind.label) · \(family.label) · 缓存\(config.cacheDurationText)"))) }
        let store = accounts
        let account = try await registration.ensureRegistered(kind: kind, existing: existing,
            checkpoint: { account in try store.save(account) }, progress: { update in
                if pending == nil { await progress(.progress(update)) }
            })
        try Task.checkCancellation()
        let results = try await optimizer.optimize(account: account, previous: previous, steps: steps, progress: progress)
        try Task.checkCancellation()
        await progress(.progress(.init(stage: .ranking, fraction: 0.96, title: "整理优选结果", detail: "按成功率、抖动和延迟排序")))
        guard results.contains(where: { $0.qualifies(settings: config) }) else {
            try checkpoints?.remove(for: config)
            throw WARPError.message("没有节点通过 WARP 出口验证，注册身份已保留。")
        }
        let cache = try NodeCache(account: account, results: results, now: now(), family: family, settings: config, previous: previous)
        await progress(.progress(.init(stage: .saving, fraction: 0.98, title: "保存节点缓存", detail: "写入 \(cache.results.count) 个可用节点，缓存\(config.cacheDurationText)")))
        try Task.checkCancellation()
        try caches.save(cache)
        await progress(.progress(.init(stage: .finalizing, fraction: 0.99, title: "完成优选", detail: "节点缓存已写入，清理已完成的优选进度")))
        try checkpoints?.remove(for: config)
        Diagnostics.record("preparation completed protocol=\(kind.rawValue) family=\(family.rawValue) nodes=\(cache.results.count) cacheDays=\(config.cacheDays) neverExpires=\(config.cacheNeverExpires) elapsed=\(Int(Date().timeIntervalSince(started)))s", process: "app")
        await progress(.progress(.init(stage: .ready, fraction: 1, title: "连接已就绪", detail: "优选完成，已保存 \(cache.results.count) 个节点")))
        return PreparedNodes(cache: cache, reusedCache: false)
    }
}

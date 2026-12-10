import Foundation

/// Persist the requirements used for a measurement, including intentionally skipped downloads.
struct ProbeQualityProfile: Codable, Equatable, Sendable {
    let strength: UserSettings.Strength
    let downloadEnabled: Bool
    let minimumMbps: Double
    var isValid: Bool { minimumMbps.isFinite && (downloadEnabled ? (0.1...1000).contains(minimumMbps) : minimumMbps == 0) }
}

struct ProbeResult: Codable, Equatable, Sendable {
    let endpoint: WARPEndpoint
    let samples: [Int32]
    let testedAt: Date
    var downloadMbps: [Double]? = nil
    var googleSuccesses: Int? = nil
    var qualityVersion: Int? = nil
    var qualityProfile: ProbeQualityProfile? = nil
    var exitCountry: String? = nil
    var exitColo: String? = nil
    var exitIP: String? = nil
    static let minimumMbps = 3.0
    var speedMbps: Double? {
        guard let values = downloadMbps, !values.isEmpty else { return nil }
        return values.min()
    }
    var jitter: Int32 {
        let window = samples.enumerated().filter { $0.offset >= qualityWindowStart }
        let groups = [window.filter { $0.offset % 2 == 0 && $0.element > 0 }.map(\.element),
                      window.filter { $0.offset % 2 == 1 && $0.element > 0 }.map(\.element)]
        return groups.map { ($0.max() ?? 0) - ($0.min() ?? 0) }.max() ?? 0
    }
    func passesStability(_ strength: UserSettings.Strength) -> Bool {
        if qualityVersion == 3, let qualityProfile, qualityProfile.strength == strength { return passesStability(qualityProfile) }
        guard qualityVersion == 2, samples.count == strength.rounds, successes.count >= strength.requiredSuccesses,
              (googleSuccesses ?? 0) >= max(1, strength.rounds / 2 - 1), let median, median <= 1500,
              Double(jitter) <= max(200, Double(median) * strength.jitterFactor) else { return false }
        return true
    }
    func qualifies(_ strength: UserSettings.Strength) -> Bool {
        if qualityVersion == 3, let qualityProfile, qualityProfile.strength == strength { return qualifies(qualityProfile) }
        guard passesStability(strength),
              let speeds = downloadMbps, speeds.count == strength.downloadRounds,
              speeds.allSatisfy({ $0.isFinite && $0 >= Self.minimumMbps }),
              let minimum = speeds.min(), let maximum = speeds.max(), minimum / maximum >= strength.speedConsistency else { return false }
        return true
    }
    func passesStability(_ profile: ProbeQualityProfile) -> Bool {
        let window = Array(samples.suffix(profile.strength.minimumRounds))
        return qualityVersion == 3 && qualityProfile == profile && profile.isValid
            && samples.count <= profile.strength.maximumRounds && window.count == profile.strength.minimumRounds
            && samples.allSatisfy { $0 > 0 || $0 == -1 } && window.allSatisfy { $0 > 0 }
            && googleSuccesses == samples.enumerated().filter { $0.offset % 2 == 1 && $0.element > 0 }.count
            && median.map { $0 <= 1500 && Double(jitter) <= max(200, Double($0) * profile.strength.jitterFactor) } == true
    }
    func qualifies(_ profile: ProbeQualityProfile) -> Bool {
        guard passesStability(profile), let speeds = downloadMbps else { return false }
        return profile.downloadEnabled ? speeds.count == 1 && speeds.allSatisfy { $0.isFinite && $0 >= profile.minimumMbps } : speeds.isEmpty
    }
    func qualifies(settings: UserSettings) -> Bool {
        qualityVersion == 4 && samples.count == settings.strength.minimumRounds && passedTraceVerification
    }
    var passedTraceVerification: Bool {
        (2...5).contains(samples.count) && samples.allSatisfy { $0 == -1 || (1...120_000).contains($0) }
            && successes.count >= 2 && (samples.last ?? -1) > 0
    }
    private var jitterBand: Int {
        let values = successes.sorted().map(Double.init)
        func median(_ v: [Double]) -> Double { (v[(v.count - 1) / 2] + v[v.count / 2]) / 2 }
        guard values.count >= 2 else { return .max }
        let center = median(values)
        return Int(median(values.map { abs($0 - center) }.sorted()) / 25)
    }
    private var p90: Int32 {
        let values = successes.sorted()
        return values.isEmpty ? .max : values[(9 * values.count + 9) / 10 - 1]
    }
    private var mean: Int32 {
        let ok = successes
        return ok.isEmpty ? .max : Int32((Double(ok.reduce(Int64(0)) { $0 + Int64($1) }) / Double(ok.count)).rounded())
    }
    private var qualityWindowStart: Int { qualityVersion == 3 ? max(0, samples.count - (qualityProfile?.strength.minimumRounds ?? samples.count)) : 0 }
    var successes: [Int32] { samples.filter { $0 > 0 } }
    var median: Int32? {
        let values = samples.dropFirst(qualityWindowStart).filter { $0 > 0 }.sorted()
        guard !values.isEmpty else { return nil }
        if qualityVersion == 4 {
            let middle = Int64(values[(values.count - 1) / 2]) + Int64(values[values.count / 2])
            return Int32((middle + 1) / 2)
        }
        return values[values.count / 2]
    }
    var localizedLabel: LocalizedText {
        let latency: LocalizedText = median.map { "\($0) ms · \(successes.count)/\(samples.count)" } ?? "无法连通"
        if qualityProfile?.downloadEnabled == false { return "\(latency) · 未测下载" }
        if let speedMbps { return "\(latency) · \(String(format: "%.1f", speedMbps)) Mbps" }
        return latency
    }
    var label: String { localizedLabel.source }
    static func isBetter(_ lhs: ProbeResult, _ rhs: ProbeResult) -> Bool {
        if lhs.qualityVersion == 4 && rhs.qualityVersion == 4 {
            let left = (lhs.successes.count + 1) * (rhs.samples.count + 2)
            let right = (rhs.successes.count + 1) * (lhs.samples.count + 2)
            if left != right { return left > right }
            let leftBand = (lhs.median ?? .max) / 100
            let rightBand = (rhs.median ?? .max) / 100
            if leftBand != rightBand { return leftBand < rightBand }
            if lhs.jitterBand != rhs.jitterBand { return lhs.jitterBand < rhs.jitterBand }
            if lhs.p90 != rhs.p90 { return lhs.p90 < rhs.p90 }
            if lhs.mean != rhs.mean { return lhs.mean < rhs.mean }
            return lhs.endpoint.id < rhs.endpoint.id
        }
        if lhs.qualityVersion == 3, rhs.qualityVersion == 3,
           let left = lhs.qualityProfile, let right = rhs.qualityProfile,
           lhs.qualifies(left), rhs.qualifies(right) {
            if lhs.median != rhs.median { return (lhs.median ?? .max) < (rhs.median ?? .max) }
            if lhs.jitter != rhs.jitter { return lhs.jitter < rhs.jitter }
            return lhs.endpoint.id < rhs.endpoint.id
        }
        if lhs.successes.count != rhs.successes.count { return lhs.successes.count > rhs.successes.count }
        if lhs.median != rhs.median { return (lhs.median ?? .max) < (rhs.median ?? .max) }
        return lhs.endpoint.id < rhs.endpoint.id
    }
    static func fastest(_ results: [ProbeResult]) -> WARPEndpoint? {
        results.filter { $0.median != nil }.min {
            if $0.median != $1.median { return ($0.median ?? .max) < ($1.median ?? .max) }
            return isBetter($0, $1)
        }?.endpoint
    }
}

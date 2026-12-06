import Foundation

struct PreparationProgress: Codable, Equatable, Sendable {
    enum Stage: String, Codable, Sendable {
        case checking, credentials, registering, enrolling, validating, registered
        case outerCredentials, outerRegistering, outerEnrolling, outerValidating, outerRegistered
        case outerCandidates, outerScreening, outerRetesting, candidates, screening, retesting
        case ranking, saving, finalizing, ready, paused, failed
    }
    let stage: Stage
    var fraction: Double
    let title: LocalizedText
    let detail: LocalizedText
    var substep: Int? = nil
    var substepTotal: Int? = nil
    var substepLabel: String? = nil
    var steps: [Stage]? = nil
    static let registrationMilestone = 0.25
    static func plan(existing: WARPAccount?, kind: WARPProtocol? = nil) -> [Stage] {
        var stages: [Stage] = [.checking]
        let chained = (kind ?? existing?.kind) == .wwarp
        if chained, existing?.outer?.identity.isRegistered != true {
            stages.append(.outerCredentials)
            if existing?.outer?.identity.id.isEmpty != false { stages.append(.outerRegistering) }
            stages += [.outerEnrolling, .outerValidating, .outerRegistered]
        }
        if existing?.hasDeviceRegistration != true {
            stages += [.credentials]
            if existing?.id.isEmpty != false { stages.append(.registering) }
            stages += [.enrolling, .validating]
        }
        stages.append(.registered)
        if chained { stages += [.outerCandidates, .outerScreening, .outerRetesting] }
        stages += [.candidates, .screening, .retesting]
        return stages + [.ranking, .saving, .finalizing]
    }
    func forLayer(outer: Bool) -> Self {
        let outerStages: [Stage: Stage] = [
            .credentials: .outerCredentials, .registering: .outerRegistering, .enrolling: .outerEnrolling,
            .validating: .outerValidating, .registered: .outerRegistered
        ]
        if outer {
            return Self(stage: outerStages[stage] ?? stage, fraction: fraction / 2, title: "外层 · \(title)", detail: detail)
        }
        return Self(stage: stage, fraction: (Self.registrationMilestone + fraction) / 2,
            title: stage == .registered ? title : "内层 · \(title)", detail: detail)
    }
    var totalSteps: Int { (steps ?? Self.plan(existing: nil)).count }
    var overallStep: Int? { (steps ?? Self.plan(existing: nil)).firstIndex(of: stage).map { $0 + 1 } }
    var displayTitle: String {
        guard let overallStep else { return title.source }
        let prefix = "\(overallStep)/\(totalSteps) \(title)"
        guard let substep, let substepTotal, let substepLabel else { return prefix }
        return prefix + " · \(substep)/\(substepTotal) \(substepLabel)"
    }
    func localizedDisplayTitle(in language: AppLanguage) -> String {
        let title = title.localized(in: language)
        guard let overallStep else { return title }
        let prefix = "\(overallStep)/\(totalSteps) \(title)"
        guard let substep, let substepTotal, let substepLabel else { return prefix }
        return prefix + " · \(substep)/\(substepTotal) " + LocalizedText(substepLabel).localized(in: language)
    }
    static let initial = Self(stage: .checking, fraction: 0, title: "检查连接准备", detail: "检查注册身份和节点缓存")
    func stopped(failed: Bool, detail: LocalizedText) -> Self {
        Self(stage: failed ? .failed : .paused, fraction: fraction, title: failed ? "准备未完成" : "已暂停", detail: detail)
    }
}

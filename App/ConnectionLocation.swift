import Foundation

/// Metadata observed through the current WARP tunnel, never inferred from the ingress IP.
struct ConnectionLocation: Equatable, Sendable {
    let country: String
    let colo: String

    init?(trace: Data) {
        let fields = Dictionary(String(decoding: trace, as: UTF8.self).split(whereSeparator: \.isNewline).compactMap { line -> (String, String)? in
            let pair = line.split(separator: "=", maxSplits: 1)
            guard pair.count == 2 else { return nil }
            return (String(pair[0]), String(pair[1]).trimmingCharacters(in: .whitespaces))
        }, uniquingKeysWith: { _, last in last })
        guard ["on", "plus"].contains(fields["warp"] ?? ""),
              let country = fields["loc"]?.uppercased(), country.utf8.count == 2,
              country.utf8.allSatisfy({ (65...90).contains($0) }),
              Self.isISORegion(country),
              let colo = fields["colo"]?.uppercased(), colo.utf8.count == 3,
              colo.utf8.allSatisfy({ (65...90).contains($0) }) else { return nil }
        // Match the previous WARP exit verification: flag from `loc`, airport from `colo`.
        // These describe different things and do not need to be in the same country.
        self.country = country; self.colo = colo
    }

    private static func isISORegion(_ code: String) -> Bool {
        if #available(iOS 16.0, *) {
            return Locale.Region.isoRegions.contains { $0.identifier == code }
        }
        return Locale.isoRegionCodes.contains(code)
    }

    var flag: String {
        return String(String.UnicodeScalarView(country.unicodeScalars.compactMap { UnicodeScalar(127397 + $0.value) }))
    }
    var label: String { "国家: \(flag)　数据中心: \(colo)" }
    func localizedLabel(in language: AppLanguage) -> String {
        let text: LocalizedText = "国家: \(flag)　数据中心: \(colo)"
        return text.localized(in: language)
    }
}

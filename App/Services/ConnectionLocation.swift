import Foundation

/// Metadata observed through the current WARP tunnel, never inferred from the ingress IP.
struct ConnectionLocation: Equatable, Sendable {
    let country: String
    let colo: String
    let ip: String?

    init(country: String, colo: String, ip: String? = nil) {
        self.country = country
        self.colo = colo
        self.ip = ip
    }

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
        self.country = country
        self.colo = colo
        let rawIP = fields["ip"]?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.ip = (rawIP?.isEmpty == false) ? rawIP : nil
    }

    private static func isISORegion(_ code: String) -> Bool {
        Locale.Region.isoRegions.contains { $0.identifier == code }
    }

    var flag: String {
        String(String.UnicodeScalarView(country.unicodeScalars.compactMap { UnicodeScalar(127397 + $0.value) }))
    }

    func localizedCountryName(in language: AppLanguage) -> String {
        language.locale.localizedString(forRegionCode: country) ?? country
    }

    func regionTitle(in language: AppLanguage) -> String {
        "\(localizedCountryName(in: language)) · \(colo)"
    }

    var label: String { "国家: \(flag)　数据中心: \(colo)" }
    func localizedLabel(in language: AppLanguage) -> String {
        let text: LocalizedText = "国家: \(flag)　数据中心: \(colo)"
        return text.localized(in: language)
    }
}

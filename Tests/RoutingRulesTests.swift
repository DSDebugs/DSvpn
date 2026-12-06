import Clash
import XCTest
@testable import TrashVPN

final class RoutingRulesTests: XCTestCase {
    private func bundle() throws -> URL {
        try XCTUnwrap(Bundle.main.url(forResource: "BundledRoutingRules", withExtension: nil))
    }

    func testOnlyChinaHasBundledRulesAndLegacySettingsDefaultToSplit() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: home) }
        let store = RoutingRuleStore(home: home)
        let migrated = try JSONDecoder().decode(UserSettings.self, from: Data(#"{"tunnelProtocol":"awg"}"#.utf8))
        XCTAssertEqual(migrated.routing, RoutingPreferences(mode: .split, region: .cn))
        XCTAssertNotNil(try store.current(region: .cn))
        XCTAssertNil(try store.current(region: .ir))
        XCTAssertNil(try store.current(region: .ru))
        for region in [RoutingRegion.ir, .ru] {
            XCTAssertFalse(FileManager.default.fileExists(atPath: try bundle().appendingPathComponent(region.rawValue).path))
        }
        let oldFingerprint = migrated.measurementFingerprint
        var changed = migrated
        changed.routing = RoutingPreferences(mode: .global, region: .ru)
        XCTAssertEqual(changed.measurementFingerprint, oldFingerprint)
    }

    func testAtomicRuleActivationValidatesPathsAndHashes() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: home) }
        let store = RoutingRuleStore(home: home)
        let old = try XCTUnwrap(store.current(region: .cn))
        let root = try bundle()
        let raw = try Data(contentsOf: root.appendingPathComponent("manifest.json"))
        var manifest = try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
        manifest["revision"] = String(repeating: "a", count: 64)
        let changed = try JSONSerialization.data(withJSONObject: manifest)
        let assets = try Dictionary(uniqueKeysWithValues: RoutingRegion.cn.providers.map {
            ($0.path, try Data(contentsOf: root.appendingPathComponent($0.path)))
        })
        var corrupt = assets
        corrupt["cn/local-domain.mrs"] = Data(repeating: 0, count: assets["cn/local-domain.mrs"]!.count)
        XCTAssertThrowsError(try store.stage(region: .cn, manifestData: changed, assets: corrupt))
        XCTAssertEqual(try store.current(region: .cn), old)
        let staged = try store.stage(region: .cn, manifestData: changed, assets: assets)
        XCTAssertEqual(try store.current(region: .cn), old)
        try store.activate(staged)
        XCTAssertEqual(try store.current(region: .cn)?.revision, staged.revision)

        var countries = try XCTUnwrap(manifest["countries"] as? [String: Any])
        countries["cn"] = ["providers": ["../local-domain.mrs"]]
        manifest["countries"] = countries
        XCTAssertThrowsError(try RoutingManifest(data: JSONSerialization.data(withJSONObject: manifest), region: .cn))
    }

    func testRetiredRulesWaitUntilTheRegionIsNoLongerSelectedOrInUse() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: home) }
        let store = RoutingRuleStore(home: home)
        let china = try XCTUnwrap(store.current(region: .cn))
        let unrelated = home.appendingPathComponent("routing/ir", isDirectory: true)
        try FileManager.default.createDirectory(at: unrelated, withIntermediateDirectories: true)

        try store.retire(region: .cn)
        try store.discardRetired(keeping: [.ru, .cn])
        XCTAssertEqual(try store.snapshot(region: .cn, revision: china.revision), china)

        // Reopen the store to check that the pending deletion survives a relaunch.
        try RoutingRuleStore(home: home).discardRetired(keeping: [.ru])
        XCTAssertThrowsError(try store.snapshot(region: .cn, revision: china.revision))
        XCTAssertFalse(FileManager.default.fileExists(atPath: home.appendingPathComponent("routing/cn").path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: unrelated.path))
        XCTAssertEqual(try store.current(region: .cn), china)
    }

    func testMihomoRoutesChinaLANAndVPNExceptionsInOrder() throws {
        try CoreRuntime.setup(isExtension: true)
        let snapshot = try XCTUnwrap(RoutingRuleStore().current(region: .cn))
        var settings = UserSettings().forProtocol(.wg)
        let endpoint = WARPEndpoint.fixtures(for: .wg)[0]
        var identity = WARPAccount.make(kind: .wg)
        identity.id = "routing"; identity.token = "mock"; identity.state = .registered
        identity.ipv4 = "172.16.0.2"; identity.peerPublicKey = WARPConfiguration.peerKey
        let split = try WARPConfiguration.render(endpoints: [endpoint], selected: endpoint, account: identity,
            tunnel: true, settings: settings, routing: snapshot)

        func policy(_ config: String, _ match: [String: String]) throws -> String {
            let query = String(decoding: try JSONSerialization.data(withJSONObject: match), as: UTF8.self)
            var error: NSError?
            let result = try XCTUnwrap(ClashMatchRuleForIOS(config, nil, query, &error), error?.localizedDescription ?? "")
            let value = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(result.value.utf8)) as? [String: Any])
            return try XCTUnwrap(value["policy"] as? String, result.value)
        }

        XCTAssertEqual(try policy(split, ["host": "www.qq.com", "network": "tcp"]), "DIRECT")
        XCTAssertEqual(try policy(split, ["ip": "192.168.1.4", "network": "tcp"]), "DIRECT")
        XCTAssertEqual(try policy(split, ["host": "www.google.com", "network": "tcp"]), endpoint.name)
        XCTAssertEqual(try policy(split, ["host": RoutingManifest.host, "network": "tcp"]), endpoint.name)
        settings.routing.mode = .global
        let global = try WARPConfiguration.render(endpoints: [endpoint], selected: endpoint, account: identity,
            tunnel: true, settings: settings, routing: snapshot)
        XCTAssertEqual(try policy(global, ["host": "www.qq.com", "network": "tcp"]), endpoint.name)
        XCTAssertEqual(try policy(global, ["ip": "192.168.1.4", "network": "tcp"]), endpoint.name)
        settings.routing = .init(mode: .split, region: .ir)
        let unavailable = try WARPConfiguration.render(endpoints: [endpoint], selected: endpoint, account: identity,
            tunnel: true, settings: settings, routing: snapshot)
        XCTAssertEqual(try policy(unavailable, ["host": "www.qq.com", "network": "tcp"]), endpoint.name)
    }
}

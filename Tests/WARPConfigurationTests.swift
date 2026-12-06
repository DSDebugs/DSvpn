import XCTest
import Clash
@testable import TrashVPN

final class WARPConfigurationTests: XCTestCase {
    private func account(_ kind: WARPProtocol) -> WARPAccount {
        var value = WARPAccount.make(kind: kind)
        value.id = "test-id"; value.token = "test-token"; value.state = .registered
        value.peerPublicKey = kind == .masque ? WARPConfiguration.masquePeerPEM : WARPConfiguration.peerKey
        value.ipv4 = "172.16.0.2"; value.ipv6 = kind == .masque ? WARPConfiguration.masqueIPv6 : ""
        return value
    }
    func testProbeCannotInstallTunnelOrListeners() throws {
        let rendered = try WARPConfiguration.render(endpoints: WARPEndpoint.fixtures(for: .wg),
            selected: WARPEndpoint.fixtures[1], account: account(.wg), tunnel: false)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(rendered.utf8)) as? [String: Any])
        XCTAssertEqual((object["tun"] as? [String: Any])?["enable"] as? Bool, false)
        for name in ["port", "socks-port", "mixed-port"] { XCTAssertEqual(object[name] as? Int, 0) }
        XCTAssertEqual(object["external-controller"] as? String, "127.0.0.1:0")
        XCTAssertFalse((object["secret"] as? String ?? "").isEmpty)
        XCTAssertEqual(object["rules"] as? [String], ["MATCH,WG 8.6.112.85:2408"])
        let proxies = try XCTUnwrap(object["proxies"] as? [[String: Any]])
        XCTAssertEqual(proxies.count, 3)
        XCTAssertTrue(proxies.allSatisfy { $0["persistent-keepalive"] as? Int == 25 })
        XCTAssertTrue(proxies.allSatisfy { $0["remote-dns-resolve"] as? Bool == false })
        XCTAssertTrue(proxies.allSatisfy { $0["allowed-ips"] as? [String] == ["0.0.0.0/0"] })
        var error: NSError?
        XCTAssertNotNil(ClashYamlToJSON(rendered, &error))
        XCTAssertNil(error)
    }

    func testAWGParametersArePreserved() throws {
        let endpoints = WARPEndpoint.fixtures(for: .awg)
        let text = try WARPConfiguration.render(endpoints: endpoints, selected: endpoints[0], account: account(.awg), tunnel: false)
        let config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        let proxies = try XCTUnwrap(config["proxies"] as? [[String: Any]])
        XCTAssertEqual(proxies.count, 4)
        let options = try XCTUnwrap(proxies[0]["amnezia-wg-option"] as? [String: Any])
        XCTAssertEqual(options["jc"] as? Int, 6)
        XCTAssertEqual(options["jmin"] as? Int, 10)
        XCTAssertEqual(options["jmax"] as? Int, 50)
        XCTAssertEqual(options["s1"] as? Int, 0)
        XCTAssertEqual(options["s2"] as? Int, 0)
        for index in 1...4 { XCTAssertEqual(options["h\(index)"] as? Int, index) }
        XCTAssertEqual(options["i1"] as? String, WARPConfiguration.awgOptions["i1"] as? String)
        XCTAssertFalse(text.contains("dialer-proxy"))
    }

    func testMASQUEUsesQUICAndNormalizedPinnedPublicKey() throws {
        let endpoints = WARPEndpoint.fixtures(for: .masque)
        let text = try WARPConfiguration.render(endpoints: endpoints, selected: endpoints[0], account: account(.masque), tunnel: true)
        let config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        let proxies = try XCTUnwrap(config["proxies"] as? [[String: Any]])
        let proxy = proxies[0]
        XCTAssertEqual(proxies.count, 4)
        XCTAssertEqual(proxy["type"] as? String, "masque")
        XCTAssertEqual(proxy["network"] as? String, "quic")
        XCTAssertEqual(proxy["sni"] as? String, "consumer-masque.cloudflareclient.com")
        XCTAssertEqual(proxy["ipv6"] as? String, WARPConfiguration.masqueIPv6 + "/128")
        XCTAssertEqual(proxy["skip-cert-verify"] as? Bool, false)
        let key = try XCTUnwrap(proxy["public-key"] as? String)
        XCTAssertEqual(Data(base64Encoded: key)?.count, 91)
        XCTAssertFalse(key.contains("BEGIN"))
        XCTAssertFalse(key.contains("\n"))
        XCTAssertNil(proxy["amnezia-wg-option"])
        XCTAssertFalse(text.contains("dialer-proxy"))
    }

    func testActualSDKAcceptsAllThreeCredentialFormats() throws {
        try CoreRuntime.setup(isExtension: false)
        for kind in WARPProtocol.singleHopCases {
            let endpoints = WARPEndpoint.fixtures(for: kind)
            let content = try WARPConfiguration.render(endpoints: endpoints, selected: endpoints[0],
                account: account(kind), tunnel: false)
            var error: NSError?
            XCTAssertTrue(ClashCheckConfig(content, &error), "\(kind.label): \(error?.localizedDescription ?? "unknown")")
        }
    }

    func testActualSDKAcceptsEveryWARPInWARPLayerPair() throws {
        var identity = account(.wwarp)
        var outerIdentity = account(.wg)
        outerIdentity.id = "outer-id"
        identity.outer = .carrier(outerIdentity)
        try CoreRuntime.setup(isExtension: false)
        for outer in WARPLayerProtocol.allCases {
            for inner in WARPLayerProtocol.allCases {
                var preferences = UserSettings().forProtocol(.wwarp)
                preferences.warpLayers = .init(inner: inner, outer: outer)
                let nodes = WARPEndpoint.fixtures(for: inner.kind).dropFirst().map {
                    WARPEndpoint.chained(inner: $0, outer: WARPEndpoint.fixtures(for: outer.kind)[0], layers: preferences.warpLayers)
                }
                let first = try XCTUnwrap(nodes.first)
                let content = try WARPConfiguration.render(endpoints: nodes, selected: first, account: identity, tunnel: false,
                    settings: preferences, probePorts: nodes.indices.map { UInt16(41000 + $0) })
                let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(content.utf8)) as? [String: Any])
                let proxies = try XCTUnwrap(object["proxies"] as? [[String: Any]])
                XCTAssertEqual(proxies.count, nodes.count + 1)
                XCTAssertTrue(proxies.allSatisfy { $0["persistent-keepalive"] as? Int == 0 })
                let carrier = try XCTUnwrap(proxies.first)
                XCTAssertEqual(carrier["private-key"] as? String, outerIdentity.privateKey)
                XCTAssertEqual(carrier["amnezia-wg-option"] != nil, outer == .awg)
                XCTAssertEqual(carrier["mtu"] as? Int, 1280)
                XCTAssertNil(carrier["dialer-proxy"])
                XCTAssertNil(carrier["dns"])
                for proxy in proxies.dropFirst() {
                    XCTAssertEqual(proxy["private-key"] as? String, identity.privateKey)
                    XCTAssertEqual(proxy["amnezia-wg-option"] != nil, inner == .awg)
                    XCTAssertEqual(proxy["dialer-proxy"] as? String, carrier["name"] as? String)
                    XCTAssertEqual(proxy["mtu"] as? Int, 1220)
                }
                XCTAssertEqual((object["tun"] as? [String: Any])?["enable"] as? Bool, false)
                XCTAssertEqual((object["listeners"] as? [[String: Any]])?.compactMap { $0["proxy"] as? String }, nodes.map(\.name))
                var error: NSError?
                XCTAssertTrue(ClashCheckConfig(content, &error), error?.localizedDescription ?? "invalid chain")
                let active = try WARPConfiguration.render(endpoints: [first], selected: first, account: identity, tunnel: true, settings: preferences)
                XCTAssertTrue(ClashCheckConfig(active, &error), error?.localizedDescription ?? "invalid chain tunnel")
                let tunnelConfig = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(active.utf8)) as? [String: Any])
                let tunnelProxies = try XCTUnwrap(tunnelConfig["proxies"] as? [[String: Any]])
                XCTAssertTrue(tunnelProxies.allSatisfy { $0["persistent-keepalive"] as? Int == 0 })
                let routes = try TunnelNetworkSettings.make(endpoint: first, mtu: 1280, dnsAddress: "198.18.0.2", preferences: preferences)
                XCTAssertEqual(routes.tunnelRemoteAddress, first.transportEndpoint.host)
                XCTAssertEqual(routes.ipv4Settings?.excludedRoutes?.map(\.destinationAddress), [first.transportEndpoint.host])
                let now = Date()
                let sample = ProbeResult(endpoint: first, samples: [70, 81, 83, 78], testedAt: now, qualityVersion: 4)
                let cache = try NodeCache(account: identity, results: [sample], now: now, settings: preferences)
                let exported = try NodeExporter.render(cache: cache, account: identity, format: .clash, mtu: 1280)
                XCTAssertEqual(exported.count, 1)
                XCTAssertTrue(exported.text.contains("dialer-proxy:"))
                XCTAssertTrue(ClashCheckConfig(exported.text, &error), error?.localizedDescription ?? "invalid chain export")
                XCTAssertThrowsError(try NodeExporter.render(cache: cache, account: identity, format: .singBox, mtu: 1280))
            }
        }
    }

    func testProtocolIdentityAndLegacyNodeMigration() throws {
        let wg = WARPEndpoint(host: "8.6.112.26", port: 2408)
        let awg = WARPEndpoint(host: "8.6.112.26", port: 2408, kind: .awg)
        XCTAssertNotEqual(wg.id, awg.id)
        let legacy = try JSONDecoder().decode(WARPEndpoint.self, from: Data(#"{"host":"8.39.125.159","port":2408}"#.utf8))
        XCTAssertEqual(legacy.kind, .wg)
        XCTAssertEqual(WARPEndpoint.lookup("8.39.125.159:2408"), legacy)
        XCTAssertEqual(WARPProtocol.allCases, [.awg, .wg, .masque, .wwarp])
        XCTAssertEqual(UserSettings().tunnelProtocol, .awg)
        let saved = try? JSONDecoder().decode(UserSettings.self, from: Data(#"{"tunnelProtocol":"wg"}"#.utf8))
        XCTAssertEqual(saved?.tunnelProtocol, .wg)
        XCTAssertThrowsError(try WARPConfiguration.render(endpoints: [wg, awg], selected: awg, account: account(.awg), tunnel: false))
    }

    func testForegroundPlatformRefusesTun() {
        let platform = CorePlatform(isExtension: false)
        var descriptor: Int32 = -1
        XCTAssertThrowsError(try platform.openTun(nil, ret0_: &descriptor))
        XCTAssertEqual(descriptor, -1)
        XCTAssertFalse(platform.underNetworkExtension())
    }

    func testFailedSamplesNeverCountAsFastest() {
        let result = ProbeResult(endpoint: WARPEndpoint.fixtures[0], samples: [-1, 80, 20], testedAt: Date())
        XCTAssertEqual(result.successes.count, 2)
        XCTAssertEqual(result.median, 80)
        XCTAssertNil(ProbeResult(endpoint: WARPEndpoint.fixtures[0], samples: [-1, -1, -1], testedAt: Date()).median)
    }
}

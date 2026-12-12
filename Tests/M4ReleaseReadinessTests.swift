import XCTest
@testable import DSVPN

final class M4ReleaseReadinessTests: XCTestCase {
    func testRustOutboundSlotConfigJSONMatchesRustSchema() throws {
        let slot = RustOutboundSlotConfig(
            slot: 1,
            id: "node-1",
            label: "JP-Express-X5-01",
            kind: "anytls",
            server: "jp.example.net",
            port: 2577,
            password: "secret",
            sni: "152734.default.cloudflare.systems",
            alpn: ["h2", "http/1.1"],
            insecure: true,
            udp: true,
            idleCheckSecs: 30,
            idleTimeoutSecs: 30,
            minIdleSession: 0
        )
        let data = try JSONEncoder().encode(slot)
        let dict = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(dict["slot"] as? Int, 1)
        XCTAssertEqual(dict["idle_check_secs"] as? Int, 30)
        XCTAssertEqual(dict["idle_timeout_secs"] as? Int, 30)
        XCTAssertEqual(dict["min_idle_session"] as? Int, 0)
        XCTAssertNil(dict["idleCheckSecs"])
    }

    func testGLaDOSBypassDomainsIncludeCoreInfra() {
        XCTAssertEqual(
            Set(GLaDOSBypassDomains.all),
            Set([".dnsbot.net", ".gladns.com", ".gladns.net", ".glados-config.com", ".glados-config.net"])
        )
    }

    func testSplitRuleIndexV2EncodesPinnedSlotAndFallbackPolicy() throws {
        let group = SplitDomainGroup(
            action: .proxy,
            outboundSlot: 3,
            fallbackPolicy: 1,
            exact: ["api.openai.com"],
            suffix: ["openai.com"],
            keyword: []
        )
        let compiled = CompiledPacketFilter.make(
            finalAction: .direct,
            ips: [[], [], []],
            groups: [group],
            names: [nil, "AI 专线", nil],
            revision: ""
        )
        let data = try SplitRuleIndex.encode(compiled)
        let index = try SplitRuleIndex(data: data, verifyDigest: true)
        let decision = index.domainMatchDecision("chat.openai.com")
        XCTAssertEqual(decision?.action, .proxy)
        XCTAssertEqual(decision?.outboundSlot, 3)
        XCTAssertEqual(decision?.fallbackPolicy, 1)
    }
}

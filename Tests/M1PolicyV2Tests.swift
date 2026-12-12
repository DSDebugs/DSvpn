import XCTest
@testable import DSVPN

final class M1PolicyV2Tests: XCTestCase {
    func testPolicyV2BinaryRoundtripWithPinnedOutboundSlots() throws {
        let compiled = CompiledPacketFilter.make(
            finalAction: .proxy,
            ips: [[], [], []],
            groups: [
                SplitDomainGroup(action: .proxy, outboundSlot: 2, fallbackPolicy: 1, exact: ["youtube.com"], suffix: ["googlevideo.com"], keyword: []),
                SplitDomainGroup(action: .direct, outboundSlot: 0, fallbackPolicy: 0, exact: ["apple.com"], suffix: ["cn"], keyword: [])
            ],
            names: ["直连", "代理", "拦截"],
            revision: ""
        )

        let raw = try SplitRuleIndex.encode(compiled)
        XCTAssertTrue(raw.starts(with: Data("DSVPNR02".utf8)))
        XCTAssertEqual(SplitRuleIndex.filename, "policy-v2.idx")

        let idx = try SplitRuleIndex(data: raw, verifyDigest: true)
        let yt = idx.domainMatchDecision("www.googlevideo.com")
        XCTAssertEqual(yt?.action, .proxy)
        XCTAssertEqual(yt?.outboundSlot, 2)
        XCTAssertEqual(yt?.fallbackPolicy, 1)

        let cn = idx.domainMatchDecision("www.baidu.cn")
        XCTAssertEqual(cn?.action, .direct)
        XCTAssertEqual(cn?.outboundSlot, 0)
        XCTAssertEqual(cn?.fallbackPolicy, 0)

        let materialized = try idx.materialize()
        XCTAssertEqual(materialized.effectiveDomainGroups.first?.outboundSlot, 2)
        XCTAssertEqual(materialized.effectiveDomainGroups.first?.fallbackPolicy, 1)
    }

    func testPolicyV2RejectsOutOfRangeOutboundSlot() {
        let invalid = CompiledPacketFilter.make(
            finalAction: .direct,
            ips: [[], [], []],
            groups: [
                SplitDomainGroup(action: .proxy, outboundSlot: 5, fallbackPolicy: 0, exact: ["bad.example.com"], suffix: [], keyword: [])
            ],
            names: [nil, nil, nil],
            revision: ""
        )
        XCTAssertThrowsError(try SplitRuleIndex.encode(invalid))
    }
}

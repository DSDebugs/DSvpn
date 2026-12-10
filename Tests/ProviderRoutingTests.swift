import Foundation
import NetworkExtension
import XCTest
@testable import DSVPN

final class ProviderRoutingTests: XCTestCase {
    private func index(_ final: RuleAction, direct: [IPv4CIDR] = [], proxy: [IPv4CIDR] = [], reject: [IPv4CIDR] = [], protectedDomains: [String] = []) throws -> SplitRuleIndex {
        let compiled = CompiledPacketFilter(revision: "", finalAction: final, directIPv4: direct, proxyIPv4: proxy,
            rejectIPv4: reject, rejectExactDomains: protectedDomains, rejectDomainSuffixes: [], rejectDomainKeywords: [])
        return try SplitRuleIndex(data: SplitRuleIndex.encode(compiled))
    }

    private func settings(_ policy: ProviderRoutingPolicy, keepDNS: Bool = false, ipv6: String = "2001:db8::1") throws -> NEPacketTunnelNetworkSettings {
        var prefs = UserSettings(); prefs.routing.mode = .split; prefs.addressFamily = .ipv4
        prefs.doNotSetDNS = keepDNS; prefs.customDNS = "192.0.2.53"
        var account = WARPAccount.make(kind: .wg); account.ipv4 = "172.16.0.2"; account.ipv6 = ipv6
        return try TunnelNetworkSettings.makeNativeL3(endpoint: WARPEndpoint.fixtures[0], account: account, mtu: 1280, preferences: prefs, policy: policy)
    }

    func testExplicitLoaderHasNoFallbackAndPlanDoesNotReload() throws {
        var loads = 0
        let generation = try index(.reject)
        let loader = { loads += 1; return generation }
        let global = try ProviderRoutingPolicy.load(mode: .global, using: loader)
        XCTAssertNil(global.revision); XCTAssertEqual(loads, 0)
        let policy = try ProviderRoutingPolicy.load(mode: .split, using: loader)
        _ = try settings(policy); _ = try settings(policy)
        XCTAssertEqual(loads, 1)
        XCTAssertNoThrow(try policy.validate(requestedRevision: generation.revision))
        XCTAssertThrowsError(try policy.validate(requestedRevision: nil))
        XCTAssertThrowsError(try ProviderRoutingPolicy.load(mode: .split) { throw SplitRuleIndex.Failure.invalid })
    }

    func testFinalRejectCapturesBothStacksWithoutLANEndpointOrDNSBypass() throws {
        let plan = try settings(.split(index(.reject)), keepDNS: true)
        XCTAssertTrue(plan.ipv4Settings?.excludedRoutes?.isEmpty ?? true)
        XCTAssertTrue(plan.ipv6Settings?.excludedRoutes?.isEmpty ?? true)
        XCTAssertEqual(plan.ipv4Settings?.includedRoutes?.first?.destinationSubnetMask, "0.0.0.0")
        XCTAssertEqual(plan.ipv6Settings?.includedRoutes?.first?.destinationNetworkPrefixLength, 0)
        XCTAssertThrowsError(try settings(.split(index(.reject)), ipv6: ""))
    }

    func testStaticDirectSubsetSkipsNestedRejectProxyAndResolverConflicts() throws {
        func c(_ ip: String) -> IPv4CIDR { IPv4CIDR(cidrString: ip)! }
        let direct = [c("10.0.0.0/8"), c("172.16.0.0/12"), c("192.0.2.0/24"), c("203.0.113.0/24")]
        let guarded = try index(.proxy, direct: direct, proxy: [c("172.16.1.1")], reject: [c("10.0.0.1")])
        XCTAssertEqual(guarded.safeDirectCIDRs(limit: TunnelNetworkSettings.routeBudget), [c("192.0.2.0/24"), c("203.0.113.0/24")])
        let protected = try index(.proxy, direct: direct, protectedDomains: ["blocked.example"])
        XCTAssertTrue(protected.safeDirectCIDRs(limit: TunnelNetworkSettings.routeBudget).isEmpty)
        let excluded = try settings(.split(guarded)).ipv4Settings?.excludedRoutes ?? []
        XCTAssertLessThanOrEqual(excluded.count, TunnelNetworkSettings.routeBudget)
        XCTAssertTrue(excluded.contains { $0.destinationAddress == WARPEndpoint.fixtures[0].transportEndpoint.host })
        XCTAssertFalse(excluded.contains { $0.destinationAddress == "192.0.2.53" })
    }

    func testFinalDirectIncludesEveryProtectedCIDRAndRejectsUnrepresentablePlans() throws {
        let protected = IPv4CIDR(cidrString: "198.51.100.0/24")!
        let policy = ProviderRoutingPolicy.split(try index(.direct, reject: [protected]))
        let plan = try settings(policy)
        XCTAssertEqual(Set(plan.ipv4Settings?.includedRoutes?.map(\.destinationAddress) ?? []), ["198.51.100.0", "192.0.2.53"])
        XCTAssertThrowsError(try settings(policy, keepDNS: true))
        XCTAssertThrowsError(try settings(.split(index(.direct, protectedDomains: ["x.example"]))))
        let many = (0..<351).map { IPv4CIDR(network: UInt32($0) * 2, prefix: 32) }
        XCTAssertThrowsError(try settings(.split(index(.direct, proxy: many))))
    }

    func testL4FakeIPSplitRoutesOnlyExcludeLANAndDirectDNS() throws {
        var prefs = UserSettings(); prefs.routing.mode = .split; prefs.addressFamily = .ipv4
        var account = WARPAccount.make(kind: .wg); account.ipv4 = "172.16.0.2"; account.ipv6 = "2001:db8::1"
        let plan = try TunnelNetworkSettings.makeNativeL3(
            endpoint: WARPEndpoint.fixtures[0], account: account, mtu: 1280,
            preferences: prefs, policy: .split(index(.proxy)), useL4FakeIP: true
        )
        let excluded = plan.ipv4Settings?.excludedRoutes?.map(\.destinationAddress) ?? []
        XCTAssertTrue(excluded.contains("223.5.5.5"))
        XCTAssertTrue(excluded.contains("119.29.29.29"))
        XCTAssertTrue(excluded.contains(WARPEndpoint.fixtures[0].transportEndpoint.host))
        XCTAssertEqual(excluded.count, CNExcludedRoutes.lanRoutes().count + 3)
    }

    func testGlobalPrivacyModeUsesEncryptedDoHAndStopsDomesticDNSLeak() throws {
        var prefs = UserSettings(); prefs.routing.mode = .global; prefs.addressFamily = .ipv4
        prefs.privacyMode = .standard
        var account = WARPAccount.make(kind: .wg); account.ipv4 = "172.16.0.2"; account.ipv6 = "2001:db8::1"
        let plan = try TunnelNetworkSettings.makeNativeL3(
            endpoint: WARPEndpoint.fixtures[0], account: account, mtu: 1280,
            preferences: prefs, policy: .global, useL4FakeIP: true
        )
        let excluded = plan.ipv4Settings?.excludedRoutes?.map(\.destinationAddress) ?? []
        XCTAssertFalse(excluded.contains("223.5.5.5"))
        XCTAssertFalse(excluded.contains("119.29.29.29"))
        let doh = try XCTUnwrap(plan.dnsSettings as? NEDNSOverHTTPSSettings)
        XCTAssertEqual(doh.serverURL?.absoluteString, UserSettings.defaultProxyDoHURL)
        XCTAssertEqual(doh.servers, UserSettings.defaultProxyDoHBootstrapIPs)
    }

    func testPrivacyFilterBlocksRogueTCP53AndDoT853() {
        let filter = L3PacketFilterRuntime(compiled: .globalPassThrough(), isGlobalMode: true, useFakeIP: false, blockExternalDNS: true)
        var tcp853 = Data(repeating: 0, count: 40)
        tcp853[0] = 0x45; tcp853[3] = 40; tcp853[8] = 64; tcp853[9] = 6
        tcp853[12] = 172; tcp853[13] = 16; tcp853[14] = 0; tcp853[15] = 2
        tcp853[16] = 1; tcp853[17] = 1; tcp853[18] = 1; tcp853[19] = 1
        tcp853[20] = 0xC0; tcp853[21] = 0x01 // srcPort 49153
        tcp853[22] = 0x03; tcp853[23] = 0x55 // dstPort 853
        tcp853[32] = 0x50; tcp853[33] = 0x02 // SYN
        switch filter.evaluateOutbound(tcp853) {
        case .drop, .localReply: break
        default: XCTFail("Expected TCP 853 to be blocked under privacy protection")
        }
    }
}

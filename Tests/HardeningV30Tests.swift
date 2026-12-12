import XCTest
@testable import DSVPN

final class HardeningV30Tests: XCTestCase {
    func testSmartPathMTUAutoSelectionAndExplicitOverride() {
        var settings = UserSettings()
        settings.mtu = 0
        // Backward-compatible property stays 1280
        XCTAssertEqual(settings.effectiveMTU, 1280)
        // Safe path MTU: unified 1280 across Wi-Fi and cellular to prevent PMTU blackhole stalls
        XCTAssertEqual(settings.effectiveMTU(for: .ipv4, isWiFi: true), 1280)
        XCTAssertEqual(settings.effectiveMTU(for: .ipv4, isWiFi: false), 1280)
        XCTAssertEqual(settings.effectiveMTU(for: .ipv6, isWiFi: true), 1280)
        XCTAssertEqual(settings.effectiveMTU(for: .ipv6, isWiFi: false), 1280)

        settings.mtu = 1420
        XCTAssertEqual(settings.effectiveMTU, 1420)
        XCTAssertEqual(settings.effectiveMTU(for: .ipv4, isWiFi: true), 1420)
        XCTAssertEqual(settings.effectiveMTU(for: .ipv4, isWiFi: false), 1420)
        XCTAssertEqual(settings.effectiveMTU(for: .ipv6, isWiFi: true), 1420)
    }

    func testOnDemandEnabledDefaultLegacyDecodeAndPersistence() throws {
        let legacyJSON = #"{"autoFailover":true,"mtu":0}"#
        let decoded = try JSONDecoder().decode(UserSettings.self, from: Data(legacyJSON.utf8))
        XCTAssertFalse(decoded.onDemandEnabled)

        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-v30-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        var settings = UserSettings()
        settings.onDemandEnabled = true
        try settings.save(root: dir)

        let reloaded = try UserSettings.load(root: dir)
        XCTAssertTrue(reloaded.onDemandEnabled)
    }

    @MainActor
    func testBackgroundRefreshTaskIdentifierFallback() {
        let id = BackgroundRefreshManager.resolvedTaskIdentifier(from: Bundle(for: HardeningV30Tests.self))
        XCTAssertFalse(id.isEmpty)
        XCTAssertTrue(id.hasSuffix(".refresh"))
    }

    func testReleasePeerKeyAndEndpointHostFormat() {
        let keyData = Data(base64Encoded: WARPConfiguration.peerKey)
        XCTAssertEqual(keyData?.count, 32)
        let ep = WARPEndpoint(host: "162.159.192.1", port: 2408, kind: .awg)
        XCTAssertEqual(ep.host, "162.159.192.1")
        XCTAssertFalse(ep.host.contains(":"))
    }

    func testLiveNodeProbeWARPOffRejected() {
        let warpOffTrace = Data("fl=12f34\nh=www.cloudflare.com\nip=203.0.113.10\nloc=JP\nwarp=off\n".utf8)
        XCTAssertFalse(LiveNodeProbe.confirmsWARP(warpOffTrace))
        XCTAssertTrue(LiveNodeProbe.confirmsReachableTrace(warpOffTrace))

        let warpTrace = Data("fl=12f34\nip=104.28.1.2\nloc=US\nwarp=on\n".utf8)
        XCTAssertTrue(LiveNodeProbe.confirmsWARP(warpTrace))
        XCTAssertTrue(LiveNodeProbe.confirmsReachableTrace(warpTrace))
    }

    func testFakeIPv6SliceWithNonZeroStartIndex() {
        var raw = Data([0xAA, 0xBB, 0xCC, 0xDD])
        let fakeBytes: [UInt8] = [0xFD, 0x00, 0x01, 0x98, 0x00, 0x18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        raw.append(contentsOf: fakeBytes)
        let slice = raw.dropFirst(4)
        XCTAssertNotEqual(slice.startIndex, 0)
        XCTAssertTrue(FakeIPv6Pool.isFakeIPv6(slice))
    }

    func testGlobalModeAllowsConfiguredPlainDNSIPsWhileBlockingOthers() {
        let googleDNS: UInt32 = (8 << 24) | (8 << 16) | (8 << 8) | 8
        let filter = L3PacketFilterRuntime(
            compiled: .globalPassThrough(),
            isGlobalMode: true,
            useFakeIP: false,
            blockExternalDNS: true,
            allowedPlainDNSIPs: [googleDNS]
        )

        func makeUDPDNS(dst: [UInt8]) -> Data {
            var pkt = [UInt8](repeating: 0, count: 40)
            pkt[0] = 0x45
            pkt[2] = 0; pkt[3] = 40
            pkt[9] = 17
            pkt[12] = 172; pkt[13] = 16; pkt[14] = 0; pkt[15] = 2
            pkt[16] = dst[0]; pkt[17] = dst[1]; pkt[18] = dst[2]; pkt[19] = dst[3]
            pkt[20] = 0xC0; pkt[21] = 0x01 // src port 49153
            pkt[22] = 0x00; pkt[23] = 0x35 // dst port 53
            pkt[24] = 0x00; pkt[25] = 20
            return Data(pkt)
        }

        if case .allow = filter.evaluateOutbound(makeUDPDNS(dst: [8, 8, 8, 8])) {
            // Expected: user-configured plain DNS IP is allowed
        } else {
            XCTFail("Configured plain DNS 8.8.8.8 should be allowed in global mode")
        }

        if case .allow = filter.evaluateOutbound(makeUDPDNS(dst: [1, 1, 1, 1])) {
            XCTFail("Unconfigured external plain DNS 1.1.1.1 should still be blocked")
        }
    }

    func testDirectDefaultSplitPresetsUseOverseasWhitelist() {
        let cfg = SplitRuleConfig.default()
        XCTAssertEqual(cfg.finalAction, .direct)
        let ids = Set(cfg.subscriptions.map(\.id))
        XCTAssertTrue(ids.contains(RuleSubscription.presetOverseasProxyID))
        XCTAssertTrue(ids.contains(RuleSubscription.presetTelegramCIDRID))
        XCTAssertTrue(ids.contains(RuleSubscription.presetAIRulesID))
        XCTAssertTrue(ids.contains(RuleSubscription.presetAppleID))
        XCTAssertTrue(ids.contains(RuleSubscription.presetAdBlockID))
        XCTAssertFalse(ids.contains(RuleSubscription.presetCNDirectDomainID))
        XCTAssertFalse(ids.contains(RuleSubscription.builtInGeoIPCNID))
        let byID = Dictionary(uniqueKeysWithValues: cfg.subscriptions.map { ($0.id, $0.url) })
        XCTAssertEqual(byID[RuleSubscription.presetAdBlockID], "https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/AWAvenue-Ads-Rule-Clash-Classical.yaml")
        XCTAssertEqual(byID[RuleSubscription.presetAIRulesID], "https://ruleset-mirror.skk.moe/Clash/non_ip/ai.txt")
        XCTAssertEqual(byID[RuleSubscription.presetAppleID], "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/apple.txt")
        XCTAssertEqual(byID[RuleSubscription.presetOverseasProxyID], "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt")
        XCTAssertEqual(byID[RuleSubscription.presetTelegramCIDRID], "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/telegramcidr.txt")
    }

    func testKernelBypassSplitRoutesCaptureOnlyFakeIPDNSAndProxyCIDRs() throws {
        let tg = IPv4CIDR(cidrString: "91.108.56.0/22")!
        let compiled = CompiledPacketFilter(
            revision: "",
            finalAction: .direct,
            directIPv4: [],
            proxyIPv4: [tg],
            rejectIPv4: [],
            rejectExactDomains: [],
            rejectDomainSuffixes: [],
            rejectDomainKeywords: [],
            proxyDomainSuffixes: ["google.com"]
        )
        let index = try SplitRuleIndex(data: SplitRuleIndex.encode(compiled))
        var prefs = UserSettings()
        prefs.routing.mode = .split
        prefs.addressFamily = .ipv4
        prefs.privacyMode = .standard
        var account = WARPAccount.make(kind: .wg)
        account.ipv4 = "172.16.0.2"
        account.ipv6 = "2001:db8::1"

        let plan = try TunnelNetworkSettings.makeNativeL3(
            endpoint: WARPEndpoint.fixtures[0], account: account, mtu: 1280,
            preferences: prefs, policy: .split(index), useL4FakeIP: true
        )
        let included = plan.ipv4Settings?.includedRoutes ?? []
        let addrs = Set(included.map(\.destinationAddress))
        XCTAssertTrue(addrs.contains("198.18.0.0"))
        XCTAssertTrue(addrs.contains("91.108.56.0"))
        XCTAssertFalse(included.contains { $0.destinationAddress == "0.0.0.0" && $0.destinationSubnetMask == "0.0.0.0" })
    }

    func testDirectDefaultDNSReturnsRealIPForDomesticAndFakeIPForProxy() throws {
        let compiled = CompiledPacketFilter(
            revision: "",
            finalAction: .direct,
            directIPv4: [],
            proxyIPv4: [],
            rejectIPv4: [],
            rejectExactDomains: [],
            rejectDomainSuffixes: [],
            rejectDomainKeywords: [],
            proxyDomainSuffixes: ["google.com"]
        )
        let index = try SplitRuleIndex(data: SplitRuleIndex.encode(compiled))
        let filter = L3PacketFilterRuntime(index: index, useFakeIP: true, blockExternalDNS: true)

        func makeDNSQueryPacket(domain: String) -> Data {
            var dns = Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            for label in domain.split(separator: ".") {
                dns.append(UInt8(label.utf8.count))
                dns.append(contentsOf: label.utf8)
            }
            dns.append(contentsOf: [0x00, 0x00, 0x01, 0x00, 0x01]) // QTYPE=A, QCLASS=IN
            let totalLen = 20 + 8 + dns.count
            var pkt = [UInt8](repeating: 0, count: 28)
            pkt[0] = 0x45
            pkt[2] = UInt8((totalLen >> 8) & 0xFF); pkt[3] = UInt8(totalLen & 0xFF)
            pkt[9] = 17
            pkt[12] = 172; pkt[13] = 16; pkt[14] = 0; pkt[15] = 2
            pkt[16] = 9; pkt[17] = 9; pkt[18] = 9; pkt[19] = 9
            pkt[20] = 0xC0; pkt[21] = 0x02
            pkt[22] = 0x00; pkt[23] = 0x35
            let udpLen = 8 + dns.count
            pkt[24] = UInt8((udpLen >> 8) & 0xFF); pkt[25] = UInt8(udpLen & 0xFF)
            var out = Data(pkt)
            out.append(dns)
            return out
        }

        if case .directDNS(let qname, _, _) = filter.evaluateOutbound(makeDNSQueryPacket(domain: "www.taobao.com")) {
            XCTAssertEqual(qname, "www.taobao.com")
        } else {
            XCTFail("Unmatched domestic domain should resolve via directDNS for kernel bypass")
        }

        if case .localReply(_, let af) = filter.evaluateOutbound(makeDNSQueryPacket(domain: "www.google.com")) {
            XCTAssertEqual(af, AF_INET)
        } else {
            XCTFail("Proxy-matched overseas domain should receive FakeIP localReply")
        }
    }

    func testIPv6DirectDefaultDNSBypassesFakeIPv6AndCachesProxyDecision() throws {
        let compiled = CompiledPacketFilter(
            revision: "",
            finalAction: .direct,
            directIPv4: [],
            proxyIPv4: [],
            rejectIPv4: [],
            rejectExactDomains: [],
            rejectDomainSuffixes: [],
            rejectDomainKeywords: [],
            proxyDomainSuffixes: ["google.com"]
        )
        let index = try SplitRuleIndex(data: SplitRuleIndex.encode(compiled))
        let filter = L3PacketFilterRuntime(index: index, useFakeIP: true, useIPv6FakeIP: true, blockExternalDNS: true)

        func makeIPv6AAAAQuery(domain: String) -> Data {
            var dns = Data([0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            for label in domain.split(separator: ".") {
                dns.append(UInt8(label.utf8.count))
                dns.append(contentsOf: label.utf8)
            }
            dns.append(contentsOf: [0x00, 0x00, 0x1C, 0x00, 0x01]) // QTYPE=AAAA, QCLASS=IN
            let udpLen = 8 + dns.count
            var pkt = [UInt8](repeating: 0, count: 48)
            pkt[0] = 0x60
            pkt[4] = UInt8((udpLen >> 8) & 0xFF); pkt[5] = UInt8(udpLen & 0xFF)
            pkt[6] = 17; pkt[7] = 64
            pkt[8] = 0x20; pkt[9] = 0x01; pkt[23] = 0x02
            pkt[24] = 0x26; pkt[25] = 0x06; pkt[39] = 0x11
            pkt[40] = 0xC0; pkt[41] = 0x05
            pkt[42] = 0x00; pkt[43] = 0x35
            pkt[44] = UInt8((udpLen >> 8) & 0xFF); pkt[45] = UInt8(udpLen & 0xFF)
            var out = Data(pkt)
            out.append(dns)
            return out
        }

        // Domestic domain over IPv6 DNS should forward via directDNS (no FakeIPv6 allocated)
        if case .directDNS(let qname, _, let ihl) = filter.evaluateOutbound(makeIPv6AAAAQuery(domain: "www.taobao.com")) {
            XCTAssertEqual(qname, "www.taobao.com")
            XCTAssertEqual(ihl, 40)
        } else {
            XCTFail("Direct IPv6 DNS query should forward via directDNS")
        }
        XCTAssertEqual(filter.fakeIPv6Pool.count, 0)

        // Overseas proxy domain should allocate FakeIPv6
        if case .localReply(_, let af) = filter.evaluateOutbound(makeIPv6AAAAQuery(domain: "www.google.com")) {
            XCTAssertEqual(af, AF_INET6)
        } else {
            XCTFail("Proxy IPv6 DNS query should return FakeIPv6 localReply")
        }
        XCTAssertEqual(filter.fakeIPv6Pool.count, 1)

        // P0-1: In IPv4-only mode (useIPv6FakeIP == false), domestic AAAA must return NODATA localReply
        // rather than forwarding real IPv6 into utun's IPv6 default capture.
        let v4OnlyFilter = L3PacketFilterRuntime(index: index, useFakeIP: true, useIPv6FakeIP: false, blockExternalDNS: true)
        if case .localReply(_, let af) = v4OnlyFilter.evaluateOutbound(makeIPv6AAAAQuery(domain: "www.taobao.com")) {
            XCTAssertEqual(af, AF_INET6)
        } else {
            XCTFail("Direct AAAA query in IPv4-only mode should return NODATA localReply")
        }
    }

    func testRuleFetcherFallbackMirrors() {
        let jsd = SplitRuleFetcher.fallbackURLs(for: "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt")
        XCTAssertEqual(jsd.count, 2)
        XCTAssertTrue(jsd[0].hasPrefix("https://fastly.jsdelivr.net/gh/"))
        XCTAssertTrue(jsd[1].hasPrefix("https://testingcf.jsdelivr.net/gh/"))

        let skk = SplitRuleFetcher.fallbackURLs(for: "https://ruleset-mirror.skk.moe/Clash/non_ip/ai.txt")
        XCTAssertEqual(skk, ["https://ruleset.skk.moe/Clash/non_ip/ai.txt"])
    }

    func testEmptyDirectDefaultSplitConfigTriggersInitialSyncNeed() {
        let cfg = SplitRuleConfig.default()
        XCTAssertEqual(cfg.finalAction, .direct)
        XCTAssertEqual(cfg.enabledRuleCount, 0)
    }

    func testVersion308Identity() {
        XCTAssertEqual(AppIdentity.fallbackVersion, "5.0.15")
    }

    func testSplitRuleIndexSkipDigestMatchesFullVerification() throws {
        let compiled = CompiledPacketFilter.make(
            finalAction: .proxy,
            ips: [[], [], []],
            groups: [SplitDomainGroup(action: .direct, exact: ["example.cn"], suffix: ["cn"], keyword: [])],
            names: ["直连", "代理", "拦截"],
            revision: ""
        )
        let raw = try SplitRuleIndex.encode(compiled)
        let full = try SplitRuleIndex(data: raw, verifyDigest: true)
        let fast = try SplitRuleIndex(data: raw, verifyDigest: false)
        XCTAssertEqual(fast.revision, full.revision)
        XCTAssertEqual(fast.domainMatch("example.cn")?.action, .direct)
    }

    func testStrictSplitAndGlobalIPv4PrivacyHardening() throws {
        var account = WARPAccount.make(kind: .wg)
        account.ipv4 = "172.16.0.2"
        account.ipv6 = "2001:db8::1"

        var globalV4 = UserSettings()
        globalV4.routing.mode = .global
        globalV4.addressFamily = .ipv4
        let globalSettings = try TunnelNetworkSettings.makeNativeL3(
            endpoint: WARPEndpoint.fixtures[0], account: account, mtu: 1280,
            preferences: globalV4, policy: .global, useL4FakeIP: true
        )
        XCTAssertNotNil(globalSettings.ipv6Settings, "Global+IPv4 should capture IPv6 to prevent dual-stack bypass")

        var strictSplit = UserSettings()
        strictSplit.routing.mode = .split
        strictSplit.addressFamily = .ipv4
        strictSplit.privacyMode = .strict
        let compiled = CompiledPacketFilter.make(finalAction: .proxy, ips: [[], [], []], groups: [], names: [nil, nil, nil], revision: "")
        let idx = try SplitRuleIndex(data: SplitRuleIndex.encode(compiled))
        let strictSettings = try TunnelNetworkSettings.makeNativeL3(
            endpoint: WARPEndpoint.fixtures[0], account: account, mtu: 1280,
            preferences: strictSplit, policy: .split(idx), useL4FakeIP: true
        )
        let excluded = strictSettings.ipv4Settings?.excludedRoutes?.map(\.destinationAddress) ?? []
        XCTAssertTrue(excluded.contains("127.0.0.0"))
        XCTAssertFalse(excluded.contains("223.5.5.5"))
        XCTAssertFalse(excluded.contains("119.29.29.29"))

        // Split mode with FINAL = DIRECT in strict privacy mode still keeps kernel-bypass
        // for domestic traffic and excludes domestic DNS resolvers.
        let directCompiled = CompiledPacketFilter.make(finalAction: .direct, ips: [[], [], []], groups: [], names: [nil, nil, nil], revision: "")
        let directIdx = try SplitRuleIndex(data: SplitRuleIndex.encode(directCompiled))
        let strictDirectSettings = try TunnelNetworkSettings.makeNativeL3(
            endpoint: WARPEndpoint.fixtures[0], account: account, mtu: 1280,
            preferences: strictSplit, policy: .split(directIdx), useL4FakeIP: true
        )
        let directIncluded = strictDirectSettings.ipv4Settings?.includedRoutes?.map(\.destinationAddress) ?? []
        let directExcluded = strictDirectSettings.ipv4Settings?.excludedRoutes?.map(\.destinationAddress) ?? []
        XCTAssertTrue(directIncluded.contains("198.18.0.0"))
        XCTAssertTrue(directExcluded.contains("223.5.5.5"))
        XCTAssertTrue(directExcluded.contains("119.29.29.29"))

        // P1-2: Custom DNS set to 223.5.5.5 must not be excluded by direct DNS bypass routes.
        var customDirectDNS = UserSettings()
        customDirectDNS.routing.mode = .split
        customDirectDNS.addressFamily = .ipv4
        customDirectDNS.privacyMode = .standard
        customDirectDNS.customDNS = "223.5.5.5"
        let customDNSSettings = try TunnelNetworkSettings.makeNativeL3(
            endpoint: WARPEndpoint.fixtures[0], account: account, mtu: 1280,
            preferences: customDirectDNS, policy: .split(idx), useL4FakeIP: true
        )
        let customExcluded = customDNSSettings.ipv4Settings?.excludedRoutes?.map(\.destinationAddress) ?? []
        XCTAssertFalse(customExcluded.contains("223.5.5.5"))
        XCTAssertTrue(customExcluded.contains("119.29.29.29"))
        XCTAssertTrue(customExcluded.contains("223.6.6.6"))
    }

    func testDomesticFamousDomainsFallbackDirectWithoutIPv6Leak() {
        let compiled = CompiledPacketFilter.make(finalAction: .direct, ips: [[], [], []], groups: [], names: [nil, nil, nil], revision: "r1")
        let index = try! SplitRuleIndex(data: SplitRuleIndex.encode(compiled))
        let filter = L3PacketFilterRuntime(index: index, isGlobalMode: false, useFakeIP: true, useIPv6FakeIP: false)

        func makeIPv6DNSQuery(domain: String, qtype: UInt16) -> Data {
            var dns = Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            for label in domain.split(separator: ".") {
                dns.append(UInt8(label.utf8.count))
                dns.append(contentsOf: label.utf8)
            }
            dns.append(0x00)
            dns.append(contentsOf: [UInt8(qtype >> 8), UInt8(qtype & 0xFF), 0x00, 0x01])
            let udpLen = UInt16(8 + dns.count)
            var pkt = Data(repeating: 0, count: 40 + Int(udpLen))
            pkt[0] = 0x60
            pkt[4] = UInt8(udpLen >> 8); pkt[5] = UInt8(udpLen & 0xFF)
            pkt[6] = 17; pkt[7] = 64
            pkt[23] = 2; pkt[39] = 1
            pkt[40] = 0xD0; pkt[41] = 0x01; pkt[42] = 0x00; pkt[43] = 53
            pkt[44] = UInt8(udpLen >> 8); pkt[45] = UInt8(udpLen & 0xFF)
            pkt.replaceSubrange(48..<pkt.count, with: dns)
            return pkt
        }

        for domain in ["www.baidu.com", "www.taobao.com", "www.bilibili.com", "v.qq.com", "dl.hdslb.com"] {
            if case .directDNS(let q, _, _) = filter.evaluateOutbound(makeIPv6DNSQuery(domain: domain, qtype: 1)) {
                XCTAssertEqual(q, domain)
            } else {
                XCTFail("Expected .directDNS for A query on \(domain)")
            }
            if case .localReply = filter.evaluateOutbound(makeIPv6DNSQuery(domain: domain, qtype: 28)) {} else {
                XCTFail("Expected NODATA localReply for AAAA on \(domain)")
            }
            if case .localReply = filter.evaluateOutbound(makeIPv6DNSQuery(domain: domain, qtype: 65)) {} else {
                XCTFail("Expected NODATA localReply for HTTPS/SVCB on \(domain)")
            }
        }

        // Pure FINAL policy: .cn domains must NOT be hardcoded to direct when FINAL = .reject.
        let rejectCompiled = CompiledPacketFilter.make(finalAction: .reject, ips: [[], [], []], groups: [], names: [nil, nil, nil], revision: "r2")
        let rejectIdx = try! SplitRuleIndex(data: SplitRuleIndex.encode(rejectCompiled))
        let rejectFilter = L3PacketFilterRuntime(index: rejectIdx, isGlobalMode: false, useFakeIP: true, useIPv6FakeIP: false)
        XCTAssertNil(rejectFilter.matchDomainForSNI("example.cn"))
        if case .localReply = rejectFilter.evaluateOutbound(makeIPv6DNSQuery(domain: "example.cn", qtype: 1)) {} else {
            XCTFail("Expected NXDOMAIN localReply for unmatched .cn when FINAL = .reject")
        }
    }

    func testIPv6ExtensionHeaderDNSBlocked() {
        let filter = L3PacketFilterRuntime(compiled: .globalPassThrough(), isGlobalMode: true, useFakeIP: false, blockExternalDNS: true)
        // IPv6 (40B) + Hop-by-Hop ext header (8B, nextHdr=6 TCP) + TCP header (20B, dstPort=853)
        var pkt = Data(repeating: 0, count: 68)
        pkt[0] = 0x60
        pkt[5] = 28 // payload length
        pkt[6] = 0  // Hop-by-Hop Options
        pkt[7] = 64
        pkt[40] = 6 // next header = TCP
        pkt[41] = 0 // ext header length = (0 + 1) * 8 = 8 bytes
        pkt[48] = 0xC0; pkt[49] = 0x01 // srcPort
        pkt[50] = 0x03; pkt[51] = 0x55 // dstPort 853
        switch filter.evaluateOutbound(pkt) {
        case .drop: break
        default: XCTFail("Expected IPv6 TCP 853 behind Hop-by-Hop extension header to be dropped")
        }
    }

    func testChunkedAndEarlyTraceResponseParsing() {
        let traceBody = "fl=21f123\nh=one.one.one.one\nip=104.28.0.1\ncol=SJC\ncolo=SJC\nloc=US\nwarp=on\nkex=X25519\n"
        let chunkHex = String(traceBody.utf8.count, radix: 16)
        let chunkedPayload = Data("\(chunkHex)\r\n\(traceBody)\r\n0\r\n\r\n".utf8)
        let decoded = NodeQualityProbe.decodeChunkedBody(chunkedPayload)
        XCTAssertNotNil(decoded)
        XCTAssertEqual(decoded?.body, Data(traceBody.utf8))
        XCTAssertEqual(decoded?.consumed, chunkedPayload.count)
        XCTAssertTrue(NodeQualityProbe.isCompleteTraceBody(Data(traceBody.utf8)))

        let fullHTTP = Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".utf8) + chunkedPayload
        XCTAssertTrue(NodeQualityProbe.verified(fullHTTP))
        XCTAssertEqual(NodeQualityProbe.parseLocation(fullHTTP)?.colo, "SJC")
    }

    func testPrivacyModeToggleDoesNotInvalidateMeasurementFingerprint() {
        var s = UserSettings()
        s.privacyMode = .off
        let fpOff = s.measurementFingerprint
        s.privacyMode = .standard
        let fpStd = s.measurementFingerprint
        s.privacyMode = .strict
        let fpStrict = s.measurementFingerprint
        XCTAssertEqual(fpOff, fpStd)
        XCTAssertEqual(fpStd, fpStrict)
    }

    func testCompileAndPublishHasNoHiddenBuiltInProxyDomains() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-pure-final-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        let store = SplitRuleStore(home: tmp)
        let compiled = try store.compileAndPublish(config: SplitRuleConfig.default())
        XCTAssertEqual(compiled.finalAction, .direct)
        XCTAssertTrue(compiled.effectiveDomainGroups.isEmpty)
        let index = try store.loadIndex()
        XCTAssertNil(index.domainMatch("www.youtube.com"))
        XCTAssertNil(index.domainMatch("googlevideo.com"))
    }

    func testPresetSeedV6MigratesProxyLiteToLoyalsoldierProxy() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-seed-v6-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        var legacy = SplitRuleConfig.default()
        legacy.presetSeedVersion = 5
        if let idx = legacy.subscriptions.firstIndex(where: { $0.id == RuleSubscription.presetOverseasProxyID }) {
            legacy.subscriptions[idx].url = "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/ProxyLite/ProxyLite.yaml"
            legacy.subscriptions[idx].lastUpdatedAt = Date()
        }
        let store = SplitRuleStore(home: tmp)
        try store.saveConfigChecked(legacy)
        let migrated = store.loadConfig()
        XCTAssertEqual(migrated.presetSeedVersion, SplitRuleConfig.currentPresetSeedVersion)
        let overseas = migrated.subscriptions.first(where: { $0.id == RuleSubscription.presetOverseasProxyID })
        XCTAssertEqual(overseas?.url, "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt")
        XCTAssertNil(overseas?.lastUpdatedAt)
    }

    func testPresetSeedV7MovesTopLogCustomGroupToBottomAboveFinal() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-seed-v7-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        var legacy = SplitRuleConfig.default()
        legacy.presetSeedVersion = 6
        let logGroup = RuleSubscription(
            id: RuleSubscription.logCustomGroupID,
            name: "日志自定义规则",
            url: "",
            action: .proxy,
            enabled: true,
            updateInterval: .manual,
            customIntervalHours: 24,
            isBuiltIn: false,
            lastUpdatedAt: Date(),
            ipCount: 0,
            domainCount: 1,
            lastError: nil,
            isCustom: true,
            customEntries: [CustomSplitRuleEntry(pattern: "example.com", matchType: .suffix, action: .proxy)]
        )
        legacy.subscriptions.insert(logGroup, at: 0)
        let store = SplitRuleStore(home: tmp)
        try store.saveConfigChecked(legacy)
        let migrated = store.loadConfig()
        XCTAssertEqual(migrated.presetSeedVersion, SplitRuleConfig.currentPresetSeedVersion)
        XCTAssertEqual(migrated.subscriptions.first?.id, RuleSubscription.presetAdBlockID)
        XCTAssertEqual(migrated.subscriptions.dropFirst().first?.id, RuleSubscription.logCustomGroupID)
    }

    func testPresetSeedV8RestoresAppleDirectBeforeOverseasProxy() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-seed-v8-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        var legacy = SplitRuleConfig.default()
        legacy.presetSeedVersion = 7
        legacy.subscriptions.removeAll { $0.id == RuleSubscription.presetAppleID }
        let store = SplitRuleStore(home: tmp)
        try store.saveConfigChecked(legacy)
        let migrated = store.loadConfig()
        XCTAssertEqual(migrated.presetSeedVersion, SplitRuleConfig.currentPresetSeedVersion)
        let appleIdx = try XCTUnwrap(migrated.subscriptions.firstIndex(where: { $0.id == RuleSubscription.presetAppleID }))
        let overseasIdx = try XCTUnwrap(migrated.subscriptions.firstIndex(where: { $0.id == RuleSubscription.presetOverseasProxyID }))
        XCTAssertLessThan(appleIdx, overseasIdx)
        XCTAssertEqual(migrated.subscriptions[appleIdx].action, .direct)
        XCTAssertEqual(migrated.subscriptions[appleIdx].url, "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/apple.txt")
    }

    func testV3084MemoryBudgetsAndAsyncSwitchTransaction() throws {
        XCTAssertEqual(SplitRuleIndex.maxBytes, 64 * 1024 * 1024)
        var events: [String] = []
        let tx = TunnelSwitchTransaction(
            installUnionRoutes: {},
            closeConnections: { events.append("close") },
            reloadTarget: { events.append("reload") },
            installTargetRoutes: {},
            saveTarget: { events.append("save") },
            reloadPrevious: { events.append("rollback") },
            installPreviousRoutes: {},
            savePrevious: {}
        )
        let exp = expectation(description: "async tx")
        var txErr: Error?
        tx.performAsync(
            installUnionRoutesAsync: { cb in events.append("union"); cb(nil) },
            installTargetRoutesAsync: { cb in events.append("target"); cb(nil) },
            installPreviousRoutesAsync: { cb in events.append("prev"); cb(nil) },
            completion: { err in txErr = err; exp.fulfill() }
        )
        wait(for: [exp], timeout: 2.0)
        XCTAssertNil(txErr)
        XCTAssertEqual(events, ["union", "close", "reload", "close", "target", "save"])
    }

    func testV310RouteCaptureModeSummaryAndCounts() {
        XCTAssertEqual(RouteCaptureMode.global.summary, "global")
        XCTAssertEqual(RouteCaptureMode.kernelBypass(included: 120, budget: 1500, truncatedReject: 0).summary, "kernel-bypass(included=120/1500)")
        XCTAssertEqual(RouteCaptureMode.kernelBypass(included: 1500, budget: 1500, truncatedReject: 14).summary, "kernel-bypass(included=1500/1500, truncatedReject=14)")
        XCTAssertEqual(RouteCaptureMode.fullCapture(reason: "proxy-cidr-overflow").summary, "full-capture(reason=proxy-cidr-overflow)")
    }

    func testApplePresetOptionalPushDirectIncludesPushSubdomain() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-apple-push-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = SplitRuleStore(home: dir)
        var appleWithoutPush = RuleSubscription.defaultAppleDirect()
        appleWithoutPush.includeApplePushDirect = false
        let cfgOff = SplitRuleConfig(subscriptions: [appleWithoutPush], finalAction: .proxy, presetSeedVersion: SplitRuleConfig.currentPresetSeedVersion)
        let compiledOff = try store.compileAndPublish(config: cfgOff)
        XCTAssertFalse(compiledOff.effectiveDomainGroups.contains { $0.suffix.contains("push.apple.com") })

        var appleWithPush = RuleSubscription.defaultAppleDirect()
        appleWithPush.includeApplePushDirect = true
        let cfgOn = SplitRuleConfig(subscriptions: [appleWithPush], finalAction: .proxy, presetSeedVersion: SplitRuleConfig.currentPresetSeedVersion)
        let compiledOn = try store.compileAndPublish(config: cfgOn)
        XCTAssertTrue(compiledOn.effectiveDomainGroups.contains { group in group.action == RuleAction.direct && group.suffix.contains("push.apple.com") })
    }
}

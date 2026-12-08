import Clash
import Darwin
import Foundation

final class CorePlatform: NSObject, ClashPlatformInterfaceProtocol {
    let isExtension: Bool
    var openTunnel: ((any ClashTunOptionsProtocol) throws -> Int32)?
    var failure: ((String) -> Void)?
    private let monitor = ApplePhysicalPathMonitor()
    private let pathQueue = DispatchQueue(label: AppIdentity.physicalPathQueueLabel)
    private let lock = NSLock()
    private var path: PhysicalPathSnapshot?
    private var listener: (any ClashInterfaceUpdateListenerProtocol)?
    private let ready = DispatchSemaphore(value: 0)
    private var process: String { isExtension ? "tunnel" : "probe" }

    init(isExtension: Bool) { self.isExtension = isExtension; super.init() }

    func prepare(family: IPAddressFamily = .ipv4) throws {
        monitor.updateHandler = { [weak self] snapshot in
            guard let self else { return }
            lock.lock(); path = snapshot; let current = listener; lock.unlock()
            publish(snapshot, to: current)
            if snapshot.isReady { ready.signal() }
            Diagnostics.record("physical path \(snapshot.interfaceName), ready=\(snapshot.isReady), ipv4=\(snapshot.supportsIPv4), ipv6=\(snapshot.supportsIPv6)", process: process)
        }
        monitor.start(queue: pathQueue)
        guard ready.wait(timeout: .now() + 8) == .success else {
            monitor.cancel()
            throw WARPError.message("未找到可用的 Wi-Fi 或蜂窝网络。")
        }
        lock.lock(); let supportsIPv6 = path?.supportsIPv6 == true; lock.unlock()
        if family == .ipv6 && !supportsIPv6 {
            monitor.cancel()
            throw WARPError.message("当前 Wi-Fi 或蜂窝网络未提供 IPv6，请切换网络或使用 IPv4。")
        }
    }

    var activeInterfaceName: String? {
        lock.lock(); defer { lock.unlock() }
        guard let name = path?.interfaceName, !name.isEmpty else { return nil }
        return name
    }

    func shutdown() { monitor.cancel(); lock.lock(); listener = nil; lock.unlock() }

    private func publish(_ path: PhysicalPathSnapshot, to listener: (any ClashInterfaceUpdateListenerProtocol)?) {
        listener?.updateDefaultInterface(path.interfaceName, interfaceIndex: Int32(bitPattern: path.interfaceIndex),
            isExpensive: path.expensive, isConstrained: path.constrained,
            supportsIPv4: path.supportsIPv4, supportsIPv6: path.supportsIPv6)
    }

    func openTun(_ options: (any ClashTunOptionsProtocol)?, ret0_: UnsafeMutablePointer<Int32>?) throws {
        guard isExtension, let options, let ret0_, let openTunnel else {
            throw WARPError.message("前台筛选禁止创建 TUN。")
        }
        ret0_.pointee = try openTunnel(options)
    }
    func underNetworkExtension() -> Bool { isExtension }
    func usePlatformAutoDetectControl() -> Bool { isExtension }
    func autoDetectControl(_ fd: Int32) throws {
        lock.lock(); let index = path?.interfaceIndex ?? 0; lock.unlock()
        guard index != 0 else { throw WARPError.message("物理网络暂不可用。") }
        try PhysicalEgressBinding.apply(.bound(index: index), to: fd)
    }
    func startDefaultInterfaceMonitor(_ listener: (any ClashInterfaceUpdateListenerProtocol)?) throws {
        lock.lock(); self.listener = listener; let current = path; lock.unlock()
        guard let current, current.isReady else { throw WARPError.message("物理网络暂不可用。") }
        publish(current, to: listener)
    }
    func closeDefaultInterfaceMonitor(_ listener: (any ClashInterfaceUpdateListenerProtocol)?) throws {
        lock.lock(); self.listener = nil; lock.unlock()
    }
    func getInterfaces() throws -> any ClashNetworkInterfaceIteratorProtocol {
        lock.lock(); let current = path; lock.unlock()
        let records = PhysicalInterfaceInventory.build(raw: PhysicalInterfaceInventory.enumerate(),
            available: current?.availableInterfaces ?? [], pathIsExpensive: current?.expensive ?? false,
            defaultInterfaceIndex: current?.interfaceIndex ?? 0, ownTunnelAddresses: ["198.18.0.1", "fdfe:dcba:9876::1"])
        return CoreInterfaceIterator(records.map { record in
            let item = ClashNetworkInterface()
            item.name = record.name; item.index = Int32(bitPattern: record.index)
            item.mtu = record.mtu; item.flags = record.flags.rawValue
            item.type = record.type.rawValue; item.metered = record.metered
            item.addresses = CoreStringIterator(record.addresses)
            return item
        })
    }
    func tunFailed(_ reason: String?) { failure?(reason ?? "内核 TUN 故障") }
    private static let suppressedProbeNoise: [String] = [
        "use of closed network connection",
        "Mihomo shutting down",
        "[Apple] deviation ",
        "[Apple] deviations published",
        "Start initial configuration in progress",
        "Geodata Loader mode:",
        "Geosite Matcher implementation:",
        "Initial configuration complete",
        "[Memory] threshold monitor armed",
        "[mem] before ",
        "[mem] after ",
        "outbound released its idle session"
    ]

    func writeLog(_ message: String?) {
        guard let message else { return }
        if !isExtension && Self.suppressedProbeNoise.contains(where: { message.contains($0) }) {
            return
        }
        Diagnostics.record(message, process: process)
    }
}

final class CoreStringIterator: NSObject, ClashStringIteratorProtocol {
    private let values: [String]
    private var index = 0
    init(_ values: [String]) { self.values = values }
    func hasNext() -> Bool { index < values.count }
    func len() -> Int32 { Int32(values.count) }
    func next() -> String { guard hasNext() else { return "" }; defer { index += 1 }; return values[index] }
}

final class CoreInterfaceIterator: NSObject, ClashNetworkInterfaceIteratorProtocol {
    private let values: [ClashNetworkInterface]
    private var index = 0
    init(_ values: [ClashNetworkInterface]) { self.values = values }
    func hasNext() -> Bool { index < values.count }
    func len() -> Int32 { Int32(values.count) }
    func next() -> ClashNetworkInterface? { guard hasNext() else { return nil }; defer { index += 1 }; return values[index] }
}

enum CoreRuntime {
    static func directory(isExtension: Bool) throws -> URL {
        // Darwin sockaddr_un.sun_path allows only 103 bytes including this directory.
        #if targetEnvironment(simulator)
        // Simulator App Group paths include the host's device/container hierarchy and exceed
        // the Unix socket limit. Isolate a short runtime directory per simulated device.
        let simulator = ProcessInfo.processInfo.environment["SIMULATOR_UDID"].flatMap(UUID.init(uuidString:))?.uuidString ?? String(getpid())
        return URL(fileURLWithPath: "/tmp/\(AppIdentity.simulatorRuntimePrefix)-\(simulator)").appendingPathComponent(isExtension ? "t" : "p")
        #else
        return try WARPConfiguration.container().appendingPathComponent(isExtension ? "t" : "p")
        #endif
    }

    static func setup(isExtension: Bool, family: IPAddressFamily = .ipv4, mtu: Int = 1280) throws {
        let directory = try directory(isExtension: isExtension)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication, .posixPermissions: 0o700])
        let options = ClashSetupOptions()
        options.basePath = directory.path
        options.workingPath = directory.appendingPathComponent("working").path
        options.tempPath = directory.appendingPathComponent("temp").path
        options.timeZone = TimeZone.current.identifier
        options.runtimeProfile = "iosPacketTunnel"
        options.logMaxLines = 100
        // The SDK reserves DisablePersistentCache for parser-only application use.
        // NewService requires a writable per-process working directory.
        options.disablePersistentCache = false
        options.memoryLimit = (isExtension ? 18 : 192) * 1024 * 1024
        options.memoryPressureShed = isExtension
        options.maxProcs = isExtension ? 1 : 2
        options.tunMTU = mtu
        options.ipQueryMode = family.queryMode
        options.tunIPv6Mode = "enabled"
        options.systemDNSServerLines = ClashSystemResolverLines()
        guard directory.appendingPathComponent("clash.sock").path.utf8.count <= 103 else {
            throw WARPError.message("内核控制接口路径过长。")
        }
        var error: NSError?
        guard ClashSetup(options, &error) else { throw error ?? WARPError.message("内核初始化失败") }
    }
}

import Foundation
import Network
import Security

/// A new TLS connection for each measurement, through a pure-Rust WARP probe bridge to 1.1.1.1:443.
final class NodeQualityProbe: @unchecked Sendable {
    enum Failure: Error { case transport, invalidResponse }
    struct TraceOutcome: Sendable {
        let latencyMS: Int32
        let location: ConnectionLocation?
    }

    private let queue = DispatchQueue(label: AppIdentity.traceQueueLabel)
    private let connection: NWConnection
    private var continuation: CheckedContinuation<TraceOutcome, Error>?
    private var timer: DispatchWorkItem?
    private var cancelled = false
    private var response = Data()
    private let handshakeOnly: Bool
    private var started: TimeInterval = 0

    init(port: UInt16, handshakeOnly: Bool) {
        self.handshakeOnly = handshakeOnly
        let tls = NWProtocolTLS.Options()
        let hostname = "one.one.one.one"
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, hostname)
        sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "http/1.1")
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trust, complete in
            let reference = sec_trust_copy_ref(trust).takeRetainedValue()
            let policy = SecPolicyCreateSSL(true, hostname as CFString)
            complete(SecTrustSetPolicies(reference, policy) == errSecSuccess && SecTrustEvaluateWithError(reference, nil))
        }, queue)
        connection = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!,
                                  using: NWParameters(tls: tls, tcp: NWProtocolTCP.Options()))
    }

    func run(timeout: TimeInterval) async throws -> Int32 {
        try await runWithLocation(timeout: timeout).latencyMS
    }

    func runWithLocation(timeout: TimeInterval) async throws -> TraceOutcome {
        try await withTaskCancellationHandler(operation: {
            try await withCheckedThrowingContinuation { continuation in
                queue.async { self.start(continuation, timeout: timeout) }
            }
        }, onCancel: {
            self.queue.async {
                self.cancelled = true
                self.finish(.failure(CancellationError()))
            }
        })
    }

    private func start(_ callback: CheckedContinuation<TraceOutcome, Error>, timeout: TimeInterval) {
        guard !cancelled else { callback.resume(throwing: CancellationError()); return }
        continuation = callback
        started = ProcessInfo.processInfo.systemUptime
        let timer = DispatchWorkItem { [weak self] in self?.finish(.failure(Failure.transport)) }
        self.timer = timer
        queue.asyncAfter(deadline: .now() + timeout, execute: timer)
        connection.stateUpdateHandler = { [weak self] state in
            guard let self, self.continuation != nil else { return }
            switch state {
            case .ready:
                if self.handshakeOnly { self.succeed(location: nil); return }
                let request = "GET /cdn-cgi/trace HTTP/1.0\r\nHost: one.one.one.one\r\nConnection: close\r\nCache-Control: no-cache\r\n\r\n"
                self.connection.send(content: Data(request.utf8), completion: .contentProcessed { error in
                    if let error { self.finish(.failure(error)) } else { self.read() }
                })
            case .failed(let error), .waiting(let error): self.finish(.failure(error))
            default: break
            }
        }
        connection.start(queue: queue)
    }

    private func read() {
        guard continuation != nil else { return }
        connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, complete, error in
            if let data { self.response.append(data) }
            if self.response.count > 32_768 { self.finish(.failure(Failure.invalidResponse)); return }
            if complete, Self.verified(self.response) {
                self.succeed(location: Self.parseLocation(self.response))
                return
            }
            if let error { self.finish(.failure(error)); return }
            if complete { self.finish(.failure(Failure.invalidResponse)); return }
            self.read()
        }
    }

    static func verified(_ response: Data) -> Bool {
        guard let body = responseBody(response) else { return false }
        return LiveNodeProbe.confirmsWARP(body)
    }

    static func parseLocation(_ response: Data) -> ConnectionLocation? {
        guard let body = responseBody(response) else { return nil }
        return ConnectionLocation(trace: body)
    }

    private static func responseBody(_ response: Data) -> Data? {
        guard let boundary = response.range(of: Data("\r\n\r\n".utf8)),
              let headers = String(data: response[..<boundary.lowerBound], encoding: .utf8),
              headers.hasPrefix("HTTP/1.0 200 ") || headers.hasPrefix("HTTP/1.1 200 ") else { return nil }
        return Data(response[boundary.upperBound...])
    }

    static func transient(_ error: Error) -> Bool {
        if error as? Failure == .transport { return true }
        guard let error = error as? NWError else { return false }
        switch error {
        case .posix(let code): return [.ECONNRESET, .ETIMEDOUT, .EPIPE, .ECONNABORTED].contains(code)
        case .tls(let code): return [errSSLClosedAbort, errSSLClosedGraceful, errSSLClosedNoNotify].contains(code)
        default: return false
        }
    }

    private func succeed(location: ConnectionLocation?) {
        let elapsed = max(1, Int32((ProcessInfo.processInfo.systemUptime - started) * 1000))
        finish(.success(TraceOutcome(latencyMS: elapsed, location: location)))
    }

    private func finish(_ result: Result<TraceOutcome, Error>) {
        guard let callback = continuation else { return }
        continuation = nil
        timer?.cancel()
        connection.stateUpdateHandler = nil
        connection.cancel()
        callback.resume(with: result)
    }
}

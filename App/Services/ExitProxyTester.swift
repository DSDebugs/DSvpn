import Foundation
import Network

/// Verifies reachability, SOCKS5 protocol handshake, and optional RFC 1929 username/password
/// authentication for a user's self-hosted double-hop exit server (supports both IP and domain).
enum ExitProxyTester {
    struct Outcome: Sendable {
        let rttMS: Int
        let authDescription: String
    }

    static func test(host: String, port: Int, username: String, password: String, timeout: TimeInterval = 5.0) async throws -> Outcome {
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard UserSettings.isValidExitProxyHost(trimmedHost) else {
            throw WARPError.message("请输入有效的落地服务器 IP 或域名。")
        }
        guard (1...65535).contains(port), let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else {
            throw WARPError.message("端口号应为 1–65535 之间的整数。")
        }

        return try await withCheckedThrowingContinuation { cont in
            let queue = DispatchQueue(label: "com.dsvpn.exitproxy.tester")
            let conn = NWConnection(host: NWEndpoint.Host(trimmedHost), port: nwPort, using: .tcp)
            let start = ProcessInfo.processInfo.systemUptime
            var finished = false

            let timer = DispatchWorkItem {
                guard !finished else { return }
                finished = true
                conn.cancel()
                cont.resume(throwing: WARPError.message("连接超时（超过 \(Int(timeout)) 秒），请检查地址、端口或防火墙。"))
            }
            queue.asyncAfter(deadline: .now() + timeout, execute: timer)

            func finish(_ result: Result<Outcome, Error>) {
                guard !finished else { return }
                finished = true
                timer.cancel()
                conn.cancel()
                cont.resume(with: result)
            }

            let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
            let hasAuth = !trimmedUser.isEmpty

            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    let greeting: [UInt8] = hasAuth ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00]
                    conn.send(content: Data(greeting), completion: .contentProcessed { err in
                        if let err {
                            finish(.failure(WARPError.message("发送 SOCKS5 握手失败：\(err.localizedDescription)")))
                            return
                        }
                        conn.receive(minimumIncompleteLength: 2, maximumLength: 2) { data, _, _, rerr in
                            if let rerr {
                                finish(.failure(WARPError.message("读取 SOCKS5 响应失败：\(rerr.localizedDescription)")))
                                return
                            }
                            guard let data, data.count == 2, data[0] == 0x05 else {
                                finish(.failure(WARPError.message("目标端口未返回有效的 SOCKS5 协议响应。")))
                                return
                            }
                            let method = data[1]
                            if method == 0xFF {
                                finish(.failure(WARPError.message("服务器拒绝了当前认证方式，请核对是否需要用户名和密码。")))
                                return
                            }
                            if method == 0x00 {
                                let ms = max(1, Int((ProcessInfo.processInfo.systemUptime - start) * 1000))
                                finish(.success(Outcome(rttMS: ms, authDescription: "无密码模式")))
                                return
                            }
                            if method == 0x02 {
                                guard hasAuth else {
                                    finish(.failure(WARPError.message("服务器要求用户名/密码认证，请填写后再测试。")))
                                    return
                                }
                                let u = Array(trimmedUser.utf8.prefix(255))
                                let p = Array(password.utf8.prefix(255))
                                var auth: [UInt8] = [0x01, UInt8(u.count)]
                                auth.append(contentsOf: u)
                                auth.append(UInt8(p.count))
                                auth.append(contentsOf: p)
                                conn.send(content: Data(auth), completion: .contentProcessed { aerr in
                                    if let aerr {
                                        finish(.failure(WARPError.message("发送认证信息失败：\(aerr.localizedDescription)")))
                                        return
                                    }
                                    conn.receive(minimumIncompleteLength: 2, maximumLength: 2) { adata, _, _, arerr in
                                        if let arerr {
                                            finish(.failure(WARPError.message("读取认证结果失败：\(arerr.localizedDescription)")))
                                            return
                                        }
                                        guard let adata, adata.count == 2 else {
                                            finish(.failure(WARPError.message("服务器返回了无效的认证响应。")))
                                            return
                                        }
                                        if adata[1] == 0x00 {
                                            let ms = max(1, Int((ProcessInfo.processInfo.systemUptime - start) * 1000))
                                            finish(.success(Outcome(rttMS: ms, authDescription: "账号密码鉴权通过")))
                                        } else {
                                            finish(.failure(WARPError.message("SOCKS5 鉴权失败，请检查用户名或密码是否正确。")))
                                        }
                                    }
                                })
                                return
                            }
                            finish(.failure(WARPError.message("服务器返回了不支持的 SOCKS5 认证方式（\(method)）。")))
                        }
                    })
                case .failed(let err):
                    finish(.failure(WARPError.message("无法连接落地服务器：\(err.localizedDescription)")))
                default:
                    break
                }
            }
            conn.start(queue: queue)
        }
    }
}

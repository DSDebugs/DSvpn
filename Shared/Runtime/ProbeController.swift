import Darwin
import Foundation

/// Reserve all ports together so candidates in the same wave cannot be assigned the same listener.
final class ProbePort {
    let number: UInt16
    private var fd: Int32

    init() throws {
        let socketFD = socket(AF_INET, SOCK_STREAM, 0)
        guard socketFD >= 0 else { throw WARPError.message("无法创建本地测速接口。") }
        var address = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        address.sin_len = UInt8(length)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let reserved = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(socketFD, $0, length) == 0 && getsockname(socketFD, $0, &length) == 0
            }
        }
        guard reserved, address.sin_port != 0 else {
            close(socketFD)
            throw WARPError.message("无法分配本地测速端口。")
        }
        number = UInt16(bigEndian: address.sin_port)
        fd = socketFD
    }
    func release() { if fd >= 0 { close(fd); fd = -1 } }
    deinit { release() }
}

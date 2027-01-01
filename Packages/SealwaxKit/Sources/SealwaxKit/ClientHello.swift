#if os(macOS)
import CryptoKit
import Foundation

/// The start of an encrypted connection, where the client says which site it wants. Many sites can share one address, so
/// this has to name the approved one too.
public enum ClientHello {
    public enum Answer: Equatable, Sendable {
        case site(String)
        /// Not enough of it yet.
        case incomplete
        /// Not TLS, no name, or a hidden one.
        case refused
    }

    public static func read(_ data: Data) -> Answer {
        switch Handshake.first(in: data) {
        case .message(1, let body): name(in: body)
        case .message, .refused: .refused
        case .incomplete: .incomplete
        }
    }

    private static func name(in hello: Data) -> Answer {
        var reader = Reader(hello), found: String?
        guard reader.take(34) != nil, reader.list(1) != nil, reader.list(2) != nil, reader.list(1) != nil, let all = reader.list(2) else { return .refused }
        var extensions = Reader(all)
        while !extensions.isAtEnd {
            guard let type = extensions.number(2), let content = extensions.list(2) else { return .refused }
            // An encrypted name can't be checked.
            if type == 0xfe0d || type == 0xffce { return .refused }
            guard type == 0 else { continue }
            var outer = Reader(content)
            guard found == nil, let names = outer.list(2), outer.isAtEnd else { return .refused }
            var inner = Reader(names)
            guard inner.number(1) == 0, let name = inner.list(2), inner.isAtEnd, let text = String(data: name, encoding: .utf8), !text.isEmpty
            else { return .refused }
            found = text.lowercased()
        }
        return found.map { .site($0) } ?? .refused
    }
}

/// What the site answers. It can ask for a second hello, which could name another site.
public enum ServerHello {
    public enum Answer: Equatable, Sendable { case wantsAnotherHello, goesOn, incomplete, refused }

    public static func read(_ data: Data) -> Answer {
        switch Handshake.first(in: data) {
        // RFC 8446, 4.1.3: this "random" value, which is the SHA-256 of a text, means HelloRetryRequest.
        case .message(2, let body) where body.count >= 34:
            body.dropFirst(2).prefix(32) == Data(SHA256.hash(data: Data("HelloRetryRequest".utf8))) ? .wantsAnotherHello : .goesOn
        case .message, .refused: .refused
        case .incomplete: .incomplete
        }
    }
}

private enum Handshake {
    enum Answer { case message(Int, Data), incomplete, refused }

    /// The first message of one side, which can be spread over several records. Warnings and the empty step that TLS 1.3 sends
    /// for old networks can come before it.
    static func first(in data: Data) -> Answer {
        var records = Reader(data), message = Data()
        while true {
            if message.count >= 4 {
                let length = message.dropFirst().prefix(3).reduce(0) { $0 << 8 | Int($1) }
                guard length < 1 << 16 else { return .refused }
                if message.count >= 4 + length { return .message(Int(message[message.startIndex]), Data(message.dropFirst(4).prefix(length))) }
            }
            guard let type = records.number(1) else { return .incomplete }
            guard type == 22 || message.isEmpty && (type == 20 || type == 21) else { return .refused }
            guard let major = records.number(1) else { return .incomplete }
            guard major == 3 else { return .refused }
            guard records.number(1) != nil, let length = records.number(2) else { return .incomplete }
            guard (1...16384).contains(length) else { return .refused }
            guard let part = records.take(length) else { return .incomplete }
            if type == 22 { message += part }
        }
    }
}

private struct Reader {
    private var rest: Data
    init(_ data: Data) { rest = data }
    var isAtEnd: Bool { rest.isEmpty }
    mutating func take(_ count: Int) -> Data? {
        guard rest.count >= count else { return nil }
        defer { rest = rest.dropFirst(count) }
        return rest.prefix(count)
    }
    mutating func number(_ bytes: Int) -> Int? { take(bytes)?.reduce(0) { $0 << 8 | Int($1) } }
    /// Something that starts with its own length.
    mutating func list(_ bytes: Int) -> Data? { number(bytes).flatMap { take($0) } }
}

/// Whether an address is on this Mac or its own network, where no approved website is.
public enum LocalAddress {
    /// An address of this Mac, and how many of its first bits are the same for its whole network.
    public struct Network: Sendable {
        public var address: Data, bits: Int
        public init(address: Data, bits: Int) { (self.address, self.bits) = (address, bits) }

        func contains(_ other: Data) -> Bool {
            guard other.count == address.count else { return false }
            return zip(address, other).enumerated().allSatisfy { index, pair in
                let left = min(8, max(0, bits - index * 8))
                return (pair.0 ^ pair.1) >> (8 - left) == 0
            }
        }
    }

    /// Of every interface that is on, without 127.0.0.1.
    public static func networks() -> [Network] {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0 else { return [] }
        defer { freeifaddrs(first) }
        func bytes(_ pointer: UnsafeMutablePointer<sockaddr>?) -> Data? {
            guard let pointer else { return nil }
            return switch Int32(pointer.pointee.sa_family) {
            case AF_INET: pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { withUnsafeBytes(of: $0.pointee.sin_addr) { Data($0) } }
            case AF_INET6: pointer.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { withUnsafeBytes(of: $0.pointee.sin6_addr) { Data($0) } }
            default: nil
            }
        }
        return sequence(first: first, next: { $0?.pointee.ifa_next }).compactMap { item in
            guard let item, item.pointee.ifa_flags & UInt32(IFF_UP) != 0, item.pointee.ifa_flags & UInt32(IFF_LOOPBACK) == 0,
                let address = bytes(item.pointee.ifa_addr)
            else { return nil }
            // A mask that is missing or that wide isn't a real network, such as a VPN for everything.
            let bits = bytes(item.pointee.ifa_netmask).map { $0.reduce(0) { $0 + $1.nonzeroBitCount } } ?? 0
            return Network(address: address, bits: bits < (address.count == 4 ? 8 : 32) ? address.count * 8 : bits)
        }
    }

    public static func contains(_ address: Data, in networks: [Network] = []) -> Bool {
        if networks.contains(where: { $0.contains(address) }) { return true }
        let bytes = [UInt8](address)
        if bytes.count == 4 {
            return switch (bytes[0], bytes[1]) {
            case (0, _), (10, _), (127, _), (224..., _), (100, 64...127), (169, 254), (172, 16...31), (192, 168): true
            default: false
            }
        }
        guard bytes.count == 16 else { return true }
        // IPv4 in an IPv6 address.
        if bytes.starts(with: Array(repeating: 0, count: 10) + [0xff, 0xff]) || bytes.starts(with: [0, 0x64, 0xff, 0x9b] + Array(repeating: 0, count: 8)) {
            return contains(Data(bytes[12...]), in: networks)
        }
        if bytes.starts(with: [0x20, 0x02]) { return contains(Data(bytes[2..<6]), in: networks) }
        // Teredo, which also holds an IPv4 address.
        if bytes.starts(with: [0x20, 0x01, 0, 0]) { return true }
        return bytes[0] & 0xe0 != 0x20
    }
}
#endif

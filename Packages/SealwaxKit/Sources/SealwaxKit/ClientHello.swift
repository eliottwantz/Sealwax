#if os(macOS)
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
        // The message can be spread over several records.
        var records = Reader(data), message = Data()
        while true {
            if message.count >= 4 {
                guard message[message.startIndex] == 1 else { return .refused }
                let length = message.dropFirst().prefix(3).reduce(0) { $0 << 8 | Int($1) }
                guard length < 1 << 16 else { return .refused }
                if message.count >= 4 + length { return name(in: message.dropFirst(4).prefix(length)) }
            }
            guard let type = records.number(1) else { return .incomplete }
            guard type == 22 else { return .refused }
            guard let major = records.number(1) else { return .incomplete }
            guard major == 3 else { return .refused }
            guard records.number(1) != nil, let length = records.number(2) else { return .incomplete }
            guard (1...16384).contains(length) else { return .refused }
            guard let part = records.take(length) else { return .incomplete }
            message += part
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
}

/// Whether an address is on this Mac or its own network, where no approved website is.
public enum LocalAddress {
    public static func contains(_ address: Data) -> Bool {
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
            return contains(Data(bytes[12...]))
        }
        if bytes.starts(with: [0x20, 0x02]) { return contains(Data(bytes[2..<6])) }
        return bytes[0] & 0xe0 != 0x20
    }
}
#endif

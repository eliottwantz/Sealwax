#if os(macOS)
import Foundation

/// What the CLI asks the app. No message in either direction ever holds a secret.
public struct RunCommand: Codable, Sendable {
    public var secrets: [SecretUse]
    public var command: [String]
    public var directory: String
    /// Only what `--env` asked for. The user sees all of it.
    public var environment: [String: String]
    /// Where to look for the program. The request shows the path that was found.
    public var searchPath: String?
    /// Nil to run outside the sealed room.
    public var room: Room?

    public struct Room: Codable, Sendable {
        public var files: [String] = [], tools: [String] = [], results: [String] = [], sites: [String] = []
        public init() {}
    }

    public init(
        secrets: [SecretUse], command: [String], directory: String, environment: [String: String], searchPath: String?, room: Room?
    ) {
        self.room = room
        self.searchPath = searchPath
        self.secrets = secrets
        self.command = command
        self.directory = directory
        self.environment = environment
    }
}

/// Files that the app reads itself, or a little data from standard input.
public struct SignCommand: Codable, Sendable {
    public var key: String
    public var paths: [String]
    public var input: Data?
    public var format: SignatureFormat
    public var directory: String

    public init(key: String, paths: [String], input: Data?, format: SignatureFormat, directory: String) {
        (self.key, self.paths, self.input, self.format, self.directory) = (key, paths, input, format, directory)
    }
}

public enum AppCommand: Codable, Sendable {
    case run(RunCommand)
    case sign(SignCommand)
}

public enum RunEvent: Codable, Sendable {
    case status(String)
    case output(Data)
    case errorOutput(Data)
    case exit(Int32)
    case failed(String)
}

/// Length-prefixed JSON over a Unix socket.
public final class Connection: @unchecked Sendable {
    let descriptor: Int32
    private let writing = NSLock()

    public init(descriptor: Int32) {
        self.descriptor = descriptor
        var on: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
    }

    deinit { close(descriptor) }

    public static var socketURL: URL {
        Identity.folder.appending(path: "agent.sock")
    }

    private static func withAddress<T>(_ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let path = socketURL.path(percentEncoded: false)
        precondition(path.utf8.count < MemoryLayout.size(ofValue: address.sun_path))
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path.utf8) }
        return withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                body($0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
    }

    public static func connect() throws -> Connection {
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        let connection = Connection(descriptor: descriptor)
        guard withAddress({ Darwin.connect(descriptor, $0, $1) }) == 0 else { throw POSIXError(.ECONNREFUSED) }
        return connection
    }

    /// Accepts connections on a thread of its own, from this user only.
    public static func listen(_ handler: @escaping @Sendable (Connection) -> Void) throws {
        let folder = socketURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        unlink(socketURL.path(percentEncoded: false))
        let listener = socket(AF_UNIX, SOCK_STREAM, 0)
        _ = fcntl(listener, F_SETFD, FD_CLOEXEC)
        guard withAddress({ bind(listener, $0, $1) }) == 0, Darwin.listen(listener, 16) == 0 else {
            throw POSIXError(.init(rawValue: errno) ?? .EIO)
        }
        chmod(socketURL.path(percentEncoded: false), 0o600)
        Thread.detachNewThread {
            while true {
                let client = accept(listener, nil, nil)
                if client < 0 { if errno == EINTR { continue } else { usleep(100_000); continue } }
                let connection = Connection(descriptor: client)
                var user: uid_t = 0, group: gid_t = 0
                guard getpeereid(client, &user, &group) == 0, user == getuid() else { continue }
                Thread.detachNewThread { handler(connection) }
            }
        }
    }

    public func send(_ message: some Encodable) throws {
        let body = try JSONEncoder().encode(message)
        var frame = withUnsafeBytes(of: UInt32(body.count).bigEndian) { Data($0) } + body
        writing.lock()
        defer { writing.unlock() }
        while !frame.isEmpty {
            let count = frame.withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) }
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { throw POSIXError(.EPIPE) }
            frame = Data(frame.dropFirst(count))
        }
    }

    /// Returns nil when the other side closed the connection.
    public func receive<T: Decodable>(_ type: T.Type) throws -> T? {
        guard let header = readExactly(4) else { return nil }
        let count = header.reduce(0) { $0 << 8 | Int($1) }
        guard count <= 8 << 20, let body = readExactly(count) else { throw SealwaxError.protocolError }
        return try JSONDecoder().decode(type, from: body)
    }

    /// Blocks until the other side goes away.
    public func waitForClose() { while readExactly(1) != nil {} }

    private func readExactly(_ count: Int) -> Data? {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 65536)
        while data.count < count {
            let got = read(descriptor, &buffer, min(buffer.count, count - data.count))
            if got < 0, errno == EINTR { continue }
            guard got > 0 else { return nil }
            data.append(contentsOf: buffer[..<got])
        }
        return data
    }
}
#endif

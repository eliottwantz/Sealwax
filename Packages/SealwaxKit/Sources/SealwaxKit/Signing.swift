import CryptoKit
import Foundation

public enum SignatureFormat: String, Codable, Sendable, CaseIterable {
    case base64, base64url, hex
    /// The 64 bytes themselves.
    case raw
    /// What `ssh-keygen -Y verify -n file` takes.
    case ssh

    /// Whether the signatures of several files can be one line each.
    public var fitsOnALine: Bool { self != .raw && self != .ssh }
}

/// One file of a signing request, as both devices show it.
public struct SignedFile: Codable, Sendable, Equatable {
    /// Where the file really is, after every link. Nil for what came through standard input.
    public var path: String?
    public var size: Int
    var hash: Data
    /// A short text from standard input, which has no name to recognize it by.
    public var text: String?

    public var name: String { path.map { Visible.text(URL(filePath: $0).lastPathComponent) } ?? "Standard input" }
    /// The SHA-256 in groups of eight, to compare with what `shasum -a 256` says.
    public var fingerprint: String {
        let hex = hash.map { String(format: "%02x", $0) }.joined()
        return stride(from: 0, to: hex.count, by: 8).map { String(hex.dropFirst($0).prefix(8)) }.joined(separator: " ")
    }
}

public struct SigningRequest: Codable, Sendable, Equatable {
    public var files: [SignedFile]
    public var format: SignatureFormat

    /// Such as "App.dmg" or "3 files".
    public var summary: String { files.count > 1 ? "\(files.count) files" : files[0].path == nil ? "standard input" : files[0].name }
}

/// Files that were read once. What is shown, approved and signed are the same bytes, whatever happens to the files.
public struct SigningJob: Sendable {
    public let request: SigningRequest
    private let contents: [Data]
    public static let sizeLimit = 2 << 30
    public static let inputLimit = 4 << 20

    /// `paths` are full ones. `input` is signed when there are none.
    public init(paths: [String], input: Data?, format: SignatureFormat) throws {
        guard paths.isEmpty != (input == nil), paths.count <= 20 else { throw SealwaxError.badSecrets("Name 1 to 20 files to sign.") }
        guard paths.count < 2 || format.fitsOnALine else {
            throw SealwaxError.badSecrets("Sign one file at a time in the \(format.rawValue) format.")
        }
        var files: [SignedFile] = [], contents: [Data] = [], left = Self.sizeLimit
        func add(_ data: Data, path: String?) {
            var text: String?
            if path == nil, data.count <= 4000 { text = String(data: data, encoding: .utf8) }
            files.append(SignedFile(path: path, size: data.count, hash: Data(SHA256.hash(data: data)), text: text))
            contents.append(data)
        }
        if let input {
            guard !input.isEmpty, input.count <= Self.inputLimit else { throw SealwaxError.badSecrets("Standard input must have 1 byte to 4 MB.") }
            add(input, path: nil)
        }
        for path in paths {
            let (data, real) = try Self.read(path, limit: left)
            left -= data.count
            add(data, path: real)
        }
        (request, self.contents) = (SigningRequest(files: files, format: format), contents)
    }

    private static func read(_ path: String, limit: Int) throws -> (Data, String) {
        // Opening a pipe would wait for a writer.
        let descriptor = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { throw SealwaxError.badSecrets("Can't read \(Visible.text(path)).") }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var info = stat(), name = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG, fcntl(descriptor, F_GETPATH, &name) == 0 else {
            throw SealwaxError.badSecrets("\(Visible.text(path)) isn't a file.")
        }
        guard info.st_size <= limit else { throw SealwaxError.badSecrets("Sign at most 2 GB at once.") }
        // Into memory of our own. A mapped file could still change.
        var data = Data(capacity: Int(info.st_size))
        while let part = try file.read(upToCount: 8 << 20), !part.isEmpty {
            data.append(part)
            guard data.count <= limit else { throw SealwaxError.badSecrets("Sign at most 2 GB at once.") }
        }
        return (data, String(decoding: name.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self))
    }

    /// What the command prints. `key` is the 32 bytes that the vault keeps.
    public func sign(with key: Data) throws -> Data {
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: key)
        if request.format == .raw { return try key.signature(for: contents[0]) }
        let lines = try zip(request.files, contents).map { file, data in
            let signature = try text(data, key)
            return request.files.count == 1 ? signature : "\(signature)  \(file.path ?? "-")"
        }
        return Data((lines.joined(separator: "\n") + "\n").utf8)
    }

    private func text(_ data: Data, _ key: Curve25519.Signing.PrivateKey) throws -> String {
        if request.format == .ssh {
            return try SSHSignature.make(message: data, namespace: "file", key: key).trimmingCharacters(in: .newlines)
        }
        let signature = try key.signature(for: data)
        switch request.format {
        case .hex: return signature.map { String(format: "%02x", $0) }.joined()
        case .base64url:
            return signature.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
        default: return signature.base64EncodedString()
        }
    }
}

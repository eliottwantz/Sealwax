import CryptoKit
import Foundation

/// The contents of one file at the time of a request.
public struct FileFingerprint: Codable, Sendable, Equatable {
    /// Where the file really is, after every link and `..`.
    public var path: String
    var hash: Data

    init(path: String) throws {
        let file = try FileHandle(forReadingFrom: URL(filePath: path))
        defer { try? file.close() }
        var hasher = SHA256()
        while let chunk = try file.read(upToCount: 1 << 20), !chunk.isEmpty { hasher.update(data: chunk) }
        self.path = path
        hash = Data(hasher.finalize())
    }
}

/// The program and every file that its arguments name. Files those read in turn are not covered.
public struct LockedFiles: Sendable {
    /// Each name as the command will use it, with the file it led to. Nil if it wasn't a file.
    private let names: [(name: String, file: FileFingerprint?)]

    /// Each file once, for the request.
    public var files: [FileFingerprint] {
        names.compactMap(\.file).reduce(into: []) { if !$0.contains($1) { $0.append($1) } }
    }

    public init(command: [String], directory: String) throws {
        var seen = Set<String>()
        names = try command.flatMap(Self.possibleNames).compactMap { name in
            guard !name.isEmpty, !name.contains("\0"), name.utf8.count < 1024 else { return nil }
            // Joined as text. Simplifying `link/../file` first would lead to another file than the command opens.
            let full = name.hasPrefix("/") ? name : directory + "/" + name
            guard seen.insert(full).inserted else { return nil }
            return (full, try Self.realFile(full).map(FileFingerprint.init))
        }
    }

    /// The argument itself, and what follows in `--option=file` and `@file`.
    private static func possibleNames(_ argument: String) -> [String] {
        var names = [argument]
        if let equals = argument.firstIndex(of: "=") { names.append(String(argument[equals...].dropFirst())) }
        return names + names.filter { $0.hasPrefix("@") }.map { String($0.dropFirst()) }
    }

    /// Follows the path as macOS does when a program opens it. Regular files only: reading a pipe could block.
    private static func realFile(_ name: String) -> String? {
        guard let resolved = realpath(name, nil) else { return nil }
        defer { free(resolved) }
        var info = stat()
        guard stat(resolved, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return nil }
        return String(cString: resolved)
    }

    /// Every name must still lead to the same file with the same contents, and none may have become a file since.
    public func check() throws {
        for (name, file) in names {
            let real = Self.realFile(name)
            guard real == file?.path, file == nil || (try? FileFingerprint(path: real!)) == file else {
                throw SealwaxError.fileChanged(Visible.text(file?.path ?? name))
            }
        }
    }
}

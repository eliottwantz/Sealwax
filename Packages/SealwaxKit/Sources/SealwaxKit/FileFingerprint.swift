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

/// The program and every file that its arguments or added variables name. Files those read in turn are not covered.
public struct LockedFiles: Sendable {
    /// Each name as the command will use it, with the file it led to. Nil if it wasn't a file.
    private let names: [(name: String, file: FileFingerprint?)]

    /// Each file once, for the request.
    public var files: [FileFingerprint] {
        names.compactMap(\.file).reduce(into: []) { if !$0.contains($1) { $0.append($1) } }
    }

    /// `home` is what the command's shell will put in place of `~`.
    public init(command: [String], directory: String, environment: [String: String] = [:], home: String) throws {
        var seen = Set<String>()
        let texts = command + environment.sorted { $0.key < $1.key }.map(\.value)
        names = try texts.flatMap(Self.possibleNames).compactMap { name in
            guard !name.isEmpty, !name.contains("\0"), name.utf8.count < 1024 else { return nil }
            let name = name.hasPrefix("~/") ? home + name.dropFirst() : name
            // Joined as text. Simplifying `link/../file` first would lead to another file than the command opens.
            let full = name.hasPrefix("/") ? name : directory + "/" + name
            guard seen.insert(full).inserted else { return nil }
            guard !Self.isStream(full) else { throw SealwaxError.notAFile(Visible.text(name)) }
            return (full, try Self.realFile(full).map(FileFingerprint.init))
        }
    }

    /// The text itself, what follows in `--option=file`, `-Xfile` and `@file`, and each word of a list or a short script.
    /// A name too many does no harm, because only files count.
    private static func possibleNames(_ text: String) -> [String] {
        var names = [text]
        if let equals = text.firstIndex(of: "=") { names.append(String(text[equals...].dropFirst())) }
        names += text.split(whereSeparator: { $0.isWhitespace || "=:,;|&<>(){}`'\"".contains($0) }).map(String.init)
        names += names.filter { $0.hasPrefix("-") && !$0.hasPrefix("--") }.map { String($0.dropFirst(2)) }
        return names + names.filter { $0.hasPrefix("@") }.map { String($0.dropFirst()) }
    }

    /// Pipes and most devices give what another program writes at that moment, so there is nothing to lock.
    private static func isStream(_ name: String) -> Bool {
        let harmless = ["null", "zero", "random", "urandom", "stdin", "stdout", "stderr", "tty"].map { "/dev/" + $0 }
        var info = stat()
        guard !harmless.contains(name), !name.hasPrefix("/dev/fd/"), stat(name, &info) == 0 else { return false }
        return [S_IFIFO, S_IFCHR, S_IFBLK].contains(info.st_mode & S_IFMT)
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
            guard !Self.isStream(name), real == file?.path, file == nil || (try? FileFingerprint(path: real!)) == file else {
                throw SealwaxError.fileChanged(Visible.text(file?.path ?? name))
            }
        }
    }
}

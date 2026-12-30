import CryptoKit
import Foundation

/// The contents of one file at the time of a request.
public struct FileFingerprint: Codable, Sendable, Equatable {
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

    /// Covers the program and every argument that names a file. Files those read in turn are not covered.
    public static func of(_ command: [String], directory: String) throws -> [FileFingerprint] {
        let base = URL(filePath: directory, directoryHint: .isDirectory)
        var seen = Set<String>()
        return try command.compactMap { argument in
            guard !argument.isEmpty, !argument.contains("\0"), argument.utf8.count < 1024 else { return nil }
            let path = URL(filePath: argument, relativeTo: base).standardizedFileURL.path(percentEncoded: false)
            // Regular files only: reading a pipe or a device could block or change it.
            guard let type = try? URL(filePath: path).resolvingSymlinksInPath()
                .resourceValues(forKeys: [.isRegularFileKey]), type.isRegularFile == true,
                seen.insert(path).inserted
            else { return nil }
            return try FileFingerprint(path: path)
        }
    }

    public func check() throws {
        guard (try? FileFingerprint(path: path)) == self else { throw SealwaxError.fileChanged(path) }
    }
}

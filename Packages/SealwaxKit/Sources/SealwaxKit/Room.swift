import CryptoKit
import Foundation

/// A file or folder that the sealed room gets a copy of.
public struct RoomItem: Codable, Sendable, Equatable {
    /// From the command's folder. For a tool, where it really is.
    public var path: String
    public var isTool: Bool
    /// What the command calls a tool, if that isn't the end of `path`.
    public var name: String?
    /// Nil if it's one file.
    public var fileCount: Int?
    public var size: Int
    /// Of the contents. For a folder, of every name and its contents.
    var hash: Data
}

/// Everything that a command in the sealed room can reach. Nothing else on the Mac or the internet is there for it.
public struct RoomRequest: Codable, Sendable, Equatable {
    public var items: [RoomItem]
    /// What comes back, from the command's folder.
    public var results: [String]
    public var sites: [Site]
    /// Variables with a secret that the scripts of the command name.
    var scriptVariables: [String]?
    var named: [String] { scriptVariables ?? [] }

    public struct Site: Codable, Sendable, Hashable {
        public var host: String
        public var port: Int
        public var text: String { port == 443 ? host : "\(host):\(port)" }

        /// `example.com` or `example.com:8443`.
        public init(_ text: String) throws {
            let parts = text.lowercased().split(separator: ":", omittingEmptySubsequences: false)
            let port = parts.count == 2 ? Int(parts[1]) : 443
            guard (1...2).contains(parts.count), parts[0].utf8.count <= 253, let port, (1...65535).contains(port),
                String(parts[0]).wholeMatch(of: /([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?/) != nil
            else { throw SealwaxError.badSecrets("Not a site: \(Visible.text(text)). Use a name such as example.com.") }
            (host, self.port) = (String(parts[0]), port)
        }
    }
}

#if os(macOS)
/// What is asked for the room, and the exact files that the approval covers.
public struct RoomPlan: Sendable {
    public struct Entry: Sendable, Equatable {
        /// The real file on this Mac. The room's copy must have the same hash.
        public var source: String
        /// Inside the room: under `project/`, or a name in `tools/`.
        public var path: String
        public var isTool: Bool
        public var hash: Data
    }

    public struct Link: Sendable, Equatable { public var path: String, target: String }

    public let request: RoomRequest
    public private(set) var entries: [Entry] = []
    public private(set) var links: [Link] = []
    /// Starts with a system program, `project/…` or `tools/…`.
    public let command: [String]
    /// Files of the folder that the command names, and that won't be there under that name.
    public let missing: [String]

    public static let fileLimit = 20_000
    public static let sizeLimit = 4 << 30
    private static let systemFolders = ["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"]

    /// `directory` is where the command was given. Every file and result must be in it.
    public init(
        command: [String], directory: String, searchPath: String?, files: [String], tools: [String], results: [String], sites: [String],
        variables: [String] = []
    ) throws {
        guard let name = command.first else { throw SealwaxError.protocolError }
        guard files.count + tools.count <= 100, results.count <= 50, sites.count <= 50 else {
            throw SealwaxError.badSecrets("That's too much for one command.")
        }
        guard let root = Self.real(directory) else { throw SealwaxError.badSecrets("Can't read \(Visible.text(directory)).") }
        var builder = Builder(root: root)
        for file in files { try builder.add(try Self.relative(file, directory, root)) }

        // The program itself: part of macOS, from the project, or a tool of the user.
        let program = try Runner.resolve(name, path: searchPath, directory: directory)
        var command = command
        if Self.systemFolders.contains(where: program.hasPrefix), !name.hasPrefix(".") {
            command[0] = program
        } else if name.contains("/"), let path = try? Self.relative(name, directory, root), builder.has(path) || !Self.isLink(path, in: root) {
            try builder.add(path)
            command[0] = "project/" + path
        } else {
            command[0] = "tools/" + (try builder.addTool(program, as: URL(filePath: name).lastPathComponent))
        }
        for tool in tools {
            let found = try Runner.resolve(tool, path: searchPath, directory: directory)
            if Self.systemFolders.contains(where: found.hasPrefix) { continue }
            _ = try builder.addTool(found, as: URL(filePath: tool).lastPathComponent)
        }
        self.command = command
        (entries, links) = (builder.entries, builder.links)

        let results = try results.map { result in
            let path = try Self.relative(result, directory, root, mustExist: false)
            try RoomResults.checkParent(of: path, in: root)
            guard !builder.entries.contains(where: { !$0.isTool && ($0.path == path || $0.path.hasPrefix(path + "/")) }) else {
                throw SealwaxError.badSecrets("\(Visible.text(path)) can't be both a file for the room and a result.")
            }
            return result.hasSuffix("/") ? path + "/" : path
        }
        let named = Set(command.map { $0.hasPrefix("project/") ? String($0.dropFirst(8)) : $0 }.compactMap { try? Self.relative($0, directory, root) })
        let scripts = builder.entries.filter { !$0.isTool && named.contains($0.path) }.compactMap { entry in
            try? FileHandle(forReadingFrom: URL(filePath: entry.source)).read(upToCount: 1 << 20).map { String(decoding: $0, as: UTF8.self) }
        }
        let found = variables.filter { name in scripts.contains { AccessRequest.names(name, in: $0) } }
        request = RoomRequest(
            items: builder.items, results: results, sites: try sites.map(RoomRequest.Site.init), scriptVariables: found.isEmpty ? nil : found)

        let there = Set(builder.entries.filter { !$0.isTool }.map(\.path))
        missing = command.dropFirst().filter { text in
            guard !text.hasPrefix("-"), let path = try? Self.relative(text, directory, root) else { return false }
            let isThere = there.contains(path) || there.contains { $0.hasPrefix(path + "/") }
            // A full path leads nowhere in the room, even to a file that is there.
            return text.hasPrefix("/") || !isThere && !results.contains { path == $0 || (path + "/").hasPrefix($0.hasSuffix("/") ? $0 : $0 + "/") }
        }
    }

    /// Every file must still be as it was when the command was asked for.
    public func check() throws {
        for entry in entries where (try? FileFingerprint(path: entry.source))?.hash != entry.hash {
            throw SealwaxError.fileChanged(Visible.text(entry.source))
        }
    }

    static func real(_ path: String) -> String? {
        guard let resolved = realpath(path, nil) else { return nil }
        defer { free(resolved) }
        return String(cString: resolved)
    }

    /// Whether it, or a folder on the way to it, really is somewhere else.
    private static func isLink(_ path: String, in root: String) -> Bool {
        var place = root
        return path.split(separator: "/").contains { part in
            place += "/" + part
            var info = stat()
            return lstat(place, &info) == 0 && info.st_mode & S_IFMT == S_IFLNK
        }
    }

    /// The same place, seen from the command's folder.
    private static func relative(_ name: String, _ directory: String, _ root: String, mustExist: Bool = true) throws -> String {
        var path = name
        for base in [directory, root] where path.hasPrefix(base + "/") { path = String(path.dropFirst(base.count + 1)) }
        let parts = path.split(separator: "/").filter { $0 != "." }.map(String.init)
        guard !path.hasPrefix("/"), !parts.isEmpty, !parts.contains(".."), !path.contains("\0"), path.utf8.count < 1000 else {
            throw SealwaxError.badSecrets("\(Visible.text(name)) isn't inside \(Visible.text(directory)). Run the command from a folder that has everything.")
        }
        let clean = parts.joined(separator: "/")
        guard !mustExist || access(root + "/" + clean, F_OK) == 0 else { throw SealwaxError.badSecrets("There is no \(Visible.text(name)).") }
        return clean
    }

    private struct Builder {
        let root: String
        var items: [RoomItem] = [], entries: [Entry] = [], links: [Link] = []
        private var size = 0

        init(root: String) { self.root = root }

        func has(_ path: String) -> Bool {
            items.contains { !$0.isTool && ($0.path == path || $0.fileCount != nil && path.hasPrefix($0.path + "/")) }
        }

        mutating func add(_ path: String) throws {
            guard !has(path) else { return }
            // The approval would name one file, and the command would get another.
            guard !RoomPlan.isLink(path, in: root) else {
                throw SealwaxError.badSecrets("\(Visible.text(path)) is a link, or in a linked folder. Use the path of the real file.")
            }
            let full = root + "/" + path
            var info = stat()
            guard stat(full, &info) == 0 else { throw SealwaxError.badSecrets("Can't read \(Visible.text(path)).") }
            guard info.st_mode & S_IFMT == S_IFDIR else {
                let file = try read(full)
                append(Entry(source: full, path: path, isTool: false, hash: file.hash))
                items.append(RoomItem(path: path, isTool: false, size: file.size, hash: file.hash))
                return
            }
            var hasher = SHA256(), count = 0, total = 0
            for name in try names(in: full) {
                let inner = full + "/" + name, inside = path + "/" + name
                guard lstat(inner, &info) == 0 else { throw SealwaxError.badSecrets("\(Visible.text(inside)) changed just now. Try again.") }
                var hash = Data()
                switch info.st_mode & S_IFMT {
                case S_IFDIR: continue
                case S_IFLNK:
                    let target = try FileManager.default.destinationOfSymbolicLink(atPath: inner)
                    links.append(Link(path: inside, target: target))
                    hash = Data(SHA256.hash(data: Data(target.utf8)))
                case S_IFREG:
                    let file = try read(inner)
                    append(Entry(source: inner, path: inside, isTool: false, hash: file.hash))
                    (hash, total) = (file.hash, total + file.size)
                default: throw SealwaxError.badSecrets("\(Visible.text(inside)) isn't a file.")
                }
                count += 1
                // A name can't contain a zero byte, so no two folders look the same here.
                hasher.update(data: Data("\(name)\0\(info.st_mode & S_IFMT == S_IFLNK ? "l" : "f")".utf8) + hash)
            }
            items.append(RoomItem(path: path, isTool: false, fileCount: count, size: total, hash: Data(hasher.finalize())))
        }

        mutating func addTool(_ program: String, as name: String) throws -> String {
            guard let real = RoomPlan.real(program) else { throw SealwaxError.commandNotFound(name) }
            guard URL(filePath: real).lastPathComponent != "mise" || name == "mise" else {
                throw SealwaxError.badSecrets("\(name) here is only a starter for mise. Use its full path: $(mise which \(name)).")
            }
            guard name.wholeMatch(of: /[A-Za-z0-9_][A-Za-z0-9._+-]{0,100}/) != nil else { throw SealwaxError.commandNotFound(Visible.text(name)) }
            if let old = entries.first(where: { $0.isTool && $0.path == name }) {
                guard old.source == real else { throw SealwaxError.badSecrets("Two tools are called \(name).") }
                return name
            }
            let file = try read(real)
            append(Entry(source: real, path: name, isTool: true, hash: file.hash))
            let isRenamed = URL(filePath: real).lastPathComponent != name
            items.append(RoomItem(path: real, isTool: true, name: isRenamed ? name : nil, size: file.size, hash: file.hash))
            return name
        }

        private mutating func append(_ entry: Entry) {
            if !entries.contains(where: { $0.isTool == entry.isTool && $0.path == entry.path }) { entries.append(entry) }
        }

        private func names(in folder: String) throws -> [String] {
            guard let all = FileManager.default.enumerator(atPath: folder) else { throw SealwaxError.badSecrets("Can't read \(Visible.text(folder)).") }
            var names: [String] = []
            for case let name as String in all {
                names.append(name)
                guard names.count <= RoomPlan.fileLimit else { throw SealwaxError.badSecrets("\(Visible.text(folder)) has more than \(RoomPlan.fileLimit) files.") }
            }
            return names.sorted()
        }

        private mutating func read(_ path: String) throws -> (hash: Data, size: Int) {
            let descriptor = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
            guard descriptor >= 0 else { throw SealwaxError.badSecrets("Can't read \(Visible.text(path)).") }
            let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
            var info = stat()
            guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG else {
                throw SealwaxError.badSecrets("\(Visible.text(path)) isn't a file.")
            }
            var hasher = SHA256(), count = 0
            while let chunk = try file.read(upToCount: 1 << 20), !chunk.isEmpty {
                hasher.update(data: chunk)
                count += chunk.count
                size += chunk.count
                guard size <= RoomPlan.sizeLimit, entries.count < RoomPlan.fileLimit else { throw SealwaxError.badSecrets("The room takes at most 4 GB and \(RoomPlan.fileLimit) files.") }
            }
            return (Data(hasher.finalize()), count)
        }
    }
}

/// Puts what the command made into the user's folder: everything, or nothing if a secret is in it.
public struct RoomResults {
    private let root: String
    private let needles: [Data]
    private var files: [(temporary: String, final: String)] = []

    public init(directory: String, secrets: [Data]) throws {
        guard let root = RoomPlan.real(directory) else { throw SealwaxError.badSecrets("Can't read \(Visible.text(directory)).") }
        self.root = root
        needles = Masker.needles(for: secrets)
    }

    /// A link in the folder could lead somewhere else.
    static func checkParent(of path: String, in root: String) throws {
        var folder = URL(filePath: root + "/" + path).deletingLastPathComponent().path(percentEncoded: false)
        while folder.count > 1, folder.hasSuffix("/") { folder.removeLast() }
        while access(folder, F_OK) != 0, folder.count > root.count { folder = String(folder[..<folder.lastIndex(of: "/")!]) }
        guard let real = RoomPlan.real(folder), real == root || real.hasPrefix(root + "/") else {
            throw SealwaxError.badSecrets("\(Visible.text(path)) leads outside the folder.")
        }
    }

    /// `path` is from the folder, as the room names it. Nothing shows up there before `commit`.
    public mutating func add(_ file: FileHandle, as path: String) throws {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        guard !parts.contains(where: { ["", ".", ".."].contains($0) }), !path.contains("\0") else { throw SealwaxError.protocolError }
        guard !needles.contains(where: { Data(path.utf8).range(of: $0) != nil }) else {
            throw SealwaxError.badSecrets("The name of a result has a secret in it, so nothing was brought back from the sealed room.")
        }
        try Self.checkParent(of: path, in: root)
        let final = root + "/" + path, folder = String(final[..<final.lastIndex(of: "/")!])
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        var info = stat()
        guard fstat(file.fileDescriptor, &info) == 0 else { throw SealwaxError.protocolError }
        let temporary = folder + "/.sealwax-" + UUID().uuidString
        let descriptor = open(temporary, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, info.st_mode & 0o111 == 0 ? 0o644 : 0o755)
        guard descriptor >= 0 else { throw SealwaxError.badSecrets("Can't write \(Visible.text(path)).") }
        files.append((temporary, final))
        let copy = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        let overlap = max(0, (needles.map(\.count).max() ?? 1) - 1)
        var tail = Data()
        while let chunk = try file.read(upToCount: 4 << 20), !chunk.isEmpty {
            let window = tail + chunk
            guard !needles.contains(where: { window.range(of: $0) != nil }) else {
                throw SealwaxError.badSecrets("\(Visible.text(path)) has a secret in it, so nothing was brought back from the sealed room.")
            }
            tail = Data(window.suffix(overlap))
            try copy.write(contentsOf: chunk)
        }
    }

    public mutating func commit() throws {
        for (temporary, final) in files {
            guard rename(temporary, final) == 0 else { throw SealwaxError.badSecrets("Can't write \(Visible.text(final)).") }
        }
        files = []
    }

    /// Removes what wasn't committed.
    public mutating func discard() {
        for file in files { unlink(file.temporary) }
        files = []
    }
}

extension Masker {
    /// A whole text without the secrets.
    public static func hide(_ secrets: [Data], in text: String) -> String {
        var masker = Masker(secrets: secrets)
        return String(decoding: masker.mask(Data(text.utf8)) + masker.finish(), as: UTF8.self)
    }

    /// Whether a file holds a secret, as it is or in a usual encoding.
    public static func finds(_ secrets: [Data], in data: Data) -> Bool {
        needles(for: secrets).contains { data.range(of: $0) != nil }
    }

    /// Without the shortest, because a few letters are in any file.
    static func needles(for secrets: [Data]) -> [Data] {
        Masker(secrets: secrets.filter { $0.count >= 6 }).needles.filter { $0.count >= 6 }.map { Data($0) }
    }
}
#endif

import CryptoKit
import Darwin
import Foundation

struct RoomError: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
    /// With the reason that macOS gave.
    static func system(_ text: String) -> RoomError { RoomError("\(text): \(String(cString: strerror(errno)))") }
}

/// An open folder. Every step goes from here without following a link, so no path can lead out of the room.
final class Folder {
    let descriptor: Int32

    private init(_ descriptor: Int32) { self.descriptor = descriptor }
    deinit { close(descriptor) }

    init(_ path: String) throws {
        descriptor = Darwin.open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0 else { throw RoomError.system("can't open \(path)") }
    }

    /// The hidden user may add files and change only its own. The sandbox keeps that to results and what bash needs.
    static let shared: mode_t = 0o1770

    /// Deletes a folder with everything in it. Inner folders are first moved up, because a command can put them in each other
    /// so deep that nothing could open the last one. Follows no link.
    static func remove(_ path: String) throws {
        var info = stat()
        guard lstat(path, &info) == 0 else { return }
        do {
            let top = try Folder(path), mark = UUID().uuidString
            var count = 0
            while let names = Optional(try top.names()), !names.isEmpty {
                for name in names {
                    if unlinkat(top.descriptor, name, 0) == 0 { continue }
                    let folder = try top.open(name)
                    for inner in try folder.names() where unlinkat(folder.descriptor, inner, 0) != 0 {
                        count += 1
                        guard renameat(folder.descriptor, inner, top.descriptor, "\(mark)-\(count)") == 0 else { throw RoomError.system("can't empty a folder") }
                    }
                    guard unlinkat(top.descriptor, name, AT_REMOVEDIR) == 0 else { throw RoomError.system("can't delete a folder") }
                }
            }
        }
        guard rmdir(path) == 0, lstat(path, &info) != 0 else { throw RoomError.system("can't delete \(path)") }
    }

    /// The names in a path, if it stays below the folder that it starts from.
    static func parts(_ path: String) throws -> [String] {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard path.utf8.count < 1000, !path.contains("\0"), !parts.contains(where: { ["", ".", ".."].contains($0) || $0.utf8.count > 255 }) else {
            throw RoomError("bad path")
        }
        return parts
    }

    func open(_ name: String) throws -> Folder {
        let next = openat(descriptor, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard next >= 0 else { throw RoomError.system("can't open \(name)") }
        return Folder(next)
    }

    /// The folder that holds the last part of `path`. `gid` makes missing ones, which only root can change.
    func parent(of path: String, makingFor gid: gid_t? = nil) throws -> (Folder, name: String) {
        var parts = try Self.parts(path), folder = self
        let name = parts.removeLast()
        for part in parts {
            if let gid, mkdirat(folder.descriptor, part, 0o700) == 0 {
                folder = try folder.open(part)
                try folder.set(owner: 0, group: gid, mode: Self.shared)
            } else { folder = try folder.open(part) }
        }
        return (folder, name)
    }

    func set(owner: uid_t, group: gid_t, mode: mode_t) throws {
        guard fchown(descriptor, owner, group) == 0, fchmod(descriptor, mode) == 0 else { throw RoomError.system("can't protect a folder") }
    }

    /// Copies an open file to `name`, readable for the group only, and returns the SHA-256 of the copy.
    func takeIn(_ file: Int32, as name: String, group: gid_t, isTool: Bool) throws -> Data {
        var info = stat()
        guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw RoomError("\(name) isn't a file") }
        // An instant copy, which later changes of the original don't reach. Another disk needs a real one.
        if fclonefileat(file, descriptor, name, UInt32(CLONE_NOOWNERCOPY)) != 0 {
            let new = openat(descriptor, name, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard new >= 0 else { throw RoomError.system("can't copy \(name)") }
            defer { close(new) }
            guard lseek(file, 0, SEEK_SET) == 0, fcopyfile(file, new, nil, copyfile_flags_t(COPYFILE_DATA)) == 0 else { throw RoomError.system("can't copy \(name)") }
        }
        let copy = openat(descriptor, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard copy >= 0 else { throw RoomError.system("can't copy \(name)") }
        defer { close(copy) }
        // A copy brings its access list along.
        let access = acl_init(0)
        defer { acl_free(UnsafeMutableRawPointer(access)) }
        guard fchflags(copy, 0) == 0, fchown(copy, 0, group) == 0, fchmod(copy, isTool || info.st_mode & 0o111 != 0 ? 0o550 : 0o440) == 0,
            acl_set_fd_np(copy, access, ACL_TYPE_EXTENDED) == 0 || errno == ENOTSUP || errno == ENOENT
        else { throw RoomError.system("can't protect \(name)") }
        return try Self.hash(copy)
    }

    private static func hash(_ file: Int32) throws -> Data {
        var hasher = SHA256(), offset: off_t = 0
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 1 << 20, alignment: 16)
        defer { buffer.deallocate() }
        while true {
            let count = pread(file, buffer.baseAddress, buffer.count, offset)
            guard count >= 0 else { throw RoomError.system("can't read a copy") }
            if count == 0 { return Data(hasher.finalize()) }
            hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: buffer[..<count]))
            offset += off_t(count)
        }
    }

    /// A file that the command made. Nil if there is none.
    func result(_ name: String) throws -> FileHandle? {
        let file = openat(descriptor, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if file < 0, errno == ENOENT { return nil }
        guard file >= 0 else { throw RoomError.system("can't read \(name)") }
        let handle = FileHandle(fileDescriptor: file, closeOnDealloc: true)
        var info = stat()
        // A second name could be for a file that isn't a result.
        guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1 else { throw RoomError("\(name) isn't a plain file") }
        return handle
    }

    /// Every file below, and no links.
    func files(limit: Int = 20_000) throws -> [String] {
        var found: [String] = []
        func look(_ folder: Folder, _ prefix: String, _ depth: Int) throws {
            guard depth < 100 else { throw RoomError("the results have too many folders in each other") }
            for name in try folder.names() {
                var info = stat()
                guard fstatat(folder.descriptor, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else { throw RoomError.system("can't read \(name)") }
                switch info.st_mode & S_IFMT {
                case S_IFDIR: try look(folder.open(name), prefix + name + "/", depth + 1)
                case S_IFREG: found.append(prefix + name)
                default: throw RoomError("\(prefix + name) is a link or something else that can't be brought back")
                }
                guard found.count <= limit else { throw RoomError("there are more than \(limit) results") }
            }
        }
        try look(self, "", 0)
        return found
    }

    func names() throws -> [String] {
        let copy = openat(descriptor, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard copy >= 0, let listing = fdopendir(copy) else { throw RoomError.system("can't list a folder") }
        defer { closedir(listing) }
        var names: [String] = []
        while let entry = readdir(listing) {
            let name = withUnsafePointer(to: &entry.pointee.d_name) {
                $0.withMemoryRebound(to: CChar.self, capacity: Int(entry.pointee.d_namlen) + 1) { String(cString: $0) }
            }
            if name != ".", name != ".." { names.append(name) }
        }
        return names.sorted()
    }
}

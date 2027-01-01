import Darwin
import Foundation

/// The one room of this Mac. `queue` does everything that touches its files, one thing at a time.
final class Room: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    let queue = DispatchQueue(label: "room")
    private let lock = NSLock()
    private var owner: Session?
    private var connections = 0
    private var idle: DispatchWorkItem?

    /// Also cleans up after a crash, when a command could still be there.
    func start() {
        queue.async { try? self.empty() }
        lock.withLock { exitSoon() }
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        let session = Session(self)
        lock.withLock {
            connections += 1
            idle?.cancel()
        }
        connection.exportedInterface = NSXPCInterface(with: RoomService.self)
        connection.exportedObject = session
        connection.invalidationHandler = { [self] in
            session.stop(after: 0)
            queue.async { [self] in
                // Kept if it can't be emptied, so that nobody else gets this room.
                if isOwner(session), (try? empty()) != nil { release(session) }
                lock.withLock {
                    connections -= 1
                    exitSoon()
                }
            }
        }
        connection.resume()
        return true
    }

    /// macOS starts the service again for the next request.
    private func exitSoon() {
        guard connections == 0 else { return }
        let work = DispatchWorkItem { [self] in lock.withLock { if connections == 0 { exit(0) } } }
        idle = work
        DispatchQueue.global().asyncAfter(deadline: .now() + 20, execute: work)
    }

    func claim(_ session: Session) -> Bool {
        lock.withLock {
            guard owner == nil else { return false }
            owner = session
            return true
        }
    }

    func isOwner(_ session: Session) -> Bool { lock.withLock { owner === session } }
    func release(_ session: Session) { lock.withLock { if owner === session { owner = nil } } }

    func empty() throws {
        if let user = try HiddenUser.find() {
            try user.stopAll()
            // What bash left. Nothing here follows a link, and only files of the hidden user are deleted.
            if let folder = try? Folder("/private/tmp") {
                for name in (try? folder.names()) ?? [] where name.hasPrefix("sh-thd") {
                    var info = stat()
                    if fstatat(folder.descriptor, name, &info, AT_SYMLINK_NOFOLLOW) == 0, info.st_uid == user.uid { unlinkat(folder.descriptor, name, 0) }
                }
            }
        }
        if access(RoomLink.folder, F_OK) == 0 { try FileManager.default.removeItem(atPath: RoomLink.folder) }
    }
}

/// One connection of the app, which has the room for one command.
final class Session: NSObject, RoomService, @unchecked Sendable {
    private struct Space {
        let user: HiddenUser, tools: Folder, project: Folder
        var results: [String] = []
        var hasRun = false
    }

    private let room: Room
    /// Only on the room's queue.
    private var space: Space?
    private let lock = NSLock()
    private var child: pid_t?
    private var stopped = false
    private var ended = false
    private var user: HiddenUser?

    init(_ room: Room) { self.room = room }

    /// Does one step on the room's queue, in the order of the calls.
    private func step<T: Sendable>(_ reply: @escaping @Sendable (T?, String?) -> Void, _ body: @escaping @Sendable (Session) throws -> T?) {
        room.queue.async { [self] in
            do { reply(try body(self), nil) } catch { reply(nil, error.localizedDescription) }
        }
    }

    private func current(hasRun: Bool) throws -> Space {
        guard let space, room.isOwner(self), space.hasRun == hasRun else { throw RoomError("the sealed room isn't ready for that") }
        return space
    }

    func prepare(reply: @escaping @Sendable (Int, String?) -> Void) {
        guard room.claim(self) else { return reply(RoomLink.version, "busy") }
        step({ (_: Bool?, problem) in reply(RoomLink.version, problem) }) { session in
            try session.room.empty()
            let user = try HiddenUser.findOrMake()
            func make(_ path: String, owner: uid_t, mode: mode_t) throws -> Folder {
                guard mkdir(path, 0o700) == 0 else { throw RoomError.system("can't make the sealed room") }
                let folder = try Folder(path)
                try folder.set(owner: owner, group: user.gid, mode: mode)
                return folder
            }
            // The user's own programs can't get past the first one.
            _ = try make(RoomLink.folder, owner: 0, mode: 0o710)
            let tools = try make(RoomLink.folder + "/tools", owner: 0, mode: 0o750)
            let project = try make(RoomLink.folder + "/project", owner: 0, mode: 0o750)
            _ = try make(RoomLink.folder + "/home", owner: user.uid, mode: 0o700)
            try Certificates.write(group: user.gid)
            session.space = Space(user: user, tools: tools, project: project)
            session.lock.withLock { session.user = user }
            return true
        }
    }

    func takeIn(_ file: FileHandle, path: String, isTool: Bool, reply: @escaping @Sendable (Data?, String?) -> Void) {
        step(reply) { session in
            let space = try session.current(hasRun: false)
            defer { try? file.close() }
            guard !isTool || !path.contains("/") else { throw RoomError("bad path") }
            let (folder, name) = try (isTool ? space.tools : space.project).parent(of: path, makingFor: space.user.gid)
            return try folder.takeIn(file.fileDescriptor, as: name, group: space.user.gid, isTool: isTool)
        }
    }

    func link(_ path: String, to target: String, reply: @escaping @Sendable (String?) -> Void) {
        step({ (_: Bool?, problem) in reply(problem) }) { session in
            let space = try session.current(hasRun: false)
            guard !target.isEmpty, !target.contains("\0"), target.utf8.count < 1000 else { throw RoomError("bad link") }
            // The rules of the sandbox go by where a link leads, so it opens nothing more.
            let (folder, name) = try space.project.parent(of: path, makingFor: space.user.gid)
            guard symlinkat(target, folder.descriptor, name) == 0 else { throw RoomError.system("can't make the link \(name)") }
            return true
        }
    }

    func allowResult(_ path: String, isFolder: Bool, reply: @escaping @Sendable (String?) -> Void) {
        step({ (_: Bool?, problem) in reply(problem) }) { session in
            let space = try session.current(hasRun: false)
            let (folder, name) = try space.project.parent(of: path, makingFor: space.user.gid)
            if isFolder {
                guard mkdirat(folder.descriptor, name, 0o700) == 0 else { throw RoomError.system("can't make \(name)") }
                try folder.open(name).set(owner: space.user.uid, group: space.user.gid, mode: 0o700)
            } else {
                var info = stat()
                guard fstatat(folder.descriptor, name, &info, AT_SYMLINK_NOFOLLOW) != 0 else { throw RoomError("\(name) is already there") }
                // To make a file, its folder must belong to the hidden user. The sandbox keeps everything else in it as it is.
                try folder.set(owner: space.user.uid, group: space.user.gid, mode: 0o750)
            }
            session.space?.results.append(path)
            return true
        }
    }

    func run(
        _ command: [String], variables: [String: String], proxyPort: Int, input: FileHandle, output: FileHandle, errorOutput: FileHandle,
        reply: @escaping @Sendable (Int32, String?) -> Void
    ) {
        step({ (code: Int32?, problem) in reply(code ?? -1, problem) }) { session in
            let space = try session.current(hasRun: false)
            session.space?.hasRun = true
            defer { for file in [input, output, errorOutput] { try? file.close() } }
            guard let first = command.first, (1024..<65536).contains(proxyPort) else { throw RoomError("bad command") }
            var program = first
            if !first.hasPrefix("/") {
                let parts = try Folder.parts(first)
                guard parts.count > 1, ["tools", "project"].contains(parts[0]) else { throw RoomError("bad command") }
                program = RoomLink.folder + "/" + first
            }
            let code = try session.start([program] + command.dropFirst(), variables, proxyPort, [input, output, errorOutput], space)
            // A helper such as `tee` may still be writing. Whatever else the command left ends with it.
            try space.user.stopAll(patience: 2)
            return code
        }
    }

    private func start(_ command: [String], _ variables: [String: String], _ proxyPort: Int, _ files: [FileHandle], _ space: Space) throws -> Int32 {
        let root = RoomLink.folder, home = root + "/home", project = root + "/project", tools = root + "/tools"
        let proxy = "http://127.0.0.1:\(proxyPort)", developer = "/Library/Developer/CommandLineTools"
        // Apple's own tools first, because the ones in /usr/bin only look for them.
        let environment = variables.merging([
            "PATH": "\(tools):\(developer)/usr/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": home, "TMPDIR": home + "/", "TMPPREFIX": home + "/zsh",
            "USER": RoomLink.userName, "LOGNAME": RoomLink.userName, "SHELL": "/bin/zsh", "DEVELOPER_DIR": developer, "xcrun_nocache": "1",
            "HTTPS_PROXY": proxy, "https_proxy": proxy, "HTTP_PROXY": proxy, "http_proxy": proxy, "NODE_USE_ENV_PROXY": "1",
            "SSL_CERT_FILE": Certificates.path, "CURL_CA_BUNDLE": Certificates.path, "GIT_SSL_CAINFO": Certificates.path,
            "REQUESTS_CA_BUNDLE": Certificates.path,
        ]) { $1 }.merging(["LANG": "en_US.UTF-8"]) { old, _ in old }
        var arguments = ["sandbox-exec", "-p", Sandbox.profile(results: space.results.count, proxyPort: proxyPort)]
        let paths = [("TOOLS", tools), ("PROJECT", project), ("HOME", home), ("CERTIFICATES", Certificates.path)] + space.results.enumerated().map { ("RESULT\($0)", project + "/" + $1) }
        for (name, path) in paths { arguments += ["-D", "\(name)=\(path)"] }
        let entry = try JSONEncoder().encode(
            Entry(uid: space.user.uid, gid: space.user.gid, folder: project, arguments: arguments + command, variables: environment))

        let pipe = Pipe()
        // Out of the way of the numbers that the command gets.
        let reading = fcntl(pipe.fileHandleForReading.fileDescriptor, F_DUPFD_CLOEXEC, 10)
        guard reading >= 10 else { throw RoomError.system("can't start the command") }
        try pipe.fileHandleForReading.close()
        var actions: posix_spawn_file_actions_t?, attributes: posix_spawnattr_t?
        posix_spawn_file_actions_init(&actions)
        posix_spawnattr_init(&attributes)
        defer {
            posix_spawn_file_actions_destroy(&actions)
            posix_spawnattr_destroy(&attributes)
        }
        for (number, file) in files.enumerated() { posix_spawn_file_actions_adddup2(&actions, file.fileDescriptor, Int32(number)) }
        posix_spawn_file_actions_adddup2(&actions, reading, Entry.descriptor)
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSID))
        var me = [strdup("sealwax-room"), strdup(Entry.flag), nil], none: [UnsafeMutablePointer<CChar>?] = [nil]
        defer { for text in me { free(text) } }
        guard let path = Bundle.main.executablePath else { throw RoomError("can't start the command") }

        var pid: pid_t = 0
        let problem: Int32 = lock.withLock {
            // Stopped before it started.
            guard !stopped else { return ECANCELED }
            let problem = posix_spawn(&pid, path, &actions, &attributes, &me, &none)
            if problem == 0 { child = pid }
            return problem
        }
        close(reading)
        guard problem == 0 else { throw RoomError("the command didn't start: \(String(cString: strerror(problem)))") }
        for file in files { try? file.close() }
        let writer = pipe.fileHandleForWriting
        DispatchQueue.global().async {
            try? writer.write(contentsOf: entry)
            try? writer.close()
        }

        // First only looked at, so that its number can't go to another program while `stop` may still use it.
        var info = siginfo_t(), status: Int32 = 0
        while waitid(P_PID, id_t(pid), &info, WEXITED | WNOWAIT) < 0, errno == EINTR {}
        lock.withLock {
            while waitpid(pid, &status, 0) < 0, errno == EINTR {}
            child = nil
            ended = true
        }
        return status & 0x7f == 0 ? (status >> 8) & 0xff : 128 + (status & 0x7f)
    }

    func stop() { stop(after: 5) }

    func stop(after patience: TimeInterval) {
        lock.withLock { stopped = true }
        if patience > 0 { signal(SIGTERM) }
        DispatchQueue.global().asyncAfter(deadline: .now() + patience) { self.signal(SIGKILL) }
    }

    private func signal(_ signal: Int32) {
        lock.withLock {
            // The child itself may not have become the hidden user yet.
            guard let child, !ended else { return }
            kill(child, signal)
            user?.signalAll(signal)
        }
    }

    func list(_ path: String, reply: @escaping @Sendable ([String]?, String?) -> Void) {
        step(reply) { session in
            let space = try session.current(hasRun: true)
            guard space.results.contains(path) else { throw RoomError("\(path) isn't a result") }
            let (folder, name) = try space.project.parent(of: path)
            return try folder.open(name).files()
        }
    }

    func result(_ path: String, reply: @escaping @Sendable (FileHandle?, String?) -> Void) {
        step(reply) { session in
            let space = try session.current(hasRun: true)
            guard space.results.contains(where: { path == $0 || path.hasPrefix($0 + "/") }) else { throw RoomError("\(path) isn't a result") }
            let (folder, name) = try space.project.parent(of: path)
            return try folder.result(name)
        }
    }

    func finish(reply: @escaping @Sendable (String?) -> Void) {
        step({ (_: Bool?, problem) in reply(problem) }) { session in
            guard session.room.isOwner(session) else { return true }
            session.space = nil
            try session.room.empty()
            session.room.release(session)
            return true
        }
    }

    func removeUser(reply: @escaping @Sendable (String?) -> Void) {
        guard room.claim(self) else { return reply("busy") }
        step({ (_: Bool?, problem) in reply(problem) }) { session in
            defer { session.room.release(session) }
            try session.room.empty()
            try HiddenUser.find()?.remove()
            return true
        }
    }
}

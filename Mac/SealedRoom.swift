import Foundation
import SealwaxKit
import ServiceManagement

/// Runs commands where they can reach only what the user approved. The user allows its service once in System Settings.
@MainActor @Observable
final class SealedRoom {
    enum State { case off, needsApproval, on }
    private(set) var state = State.off
    private(set) var problem: String?
    /// One command at a time has the room.
    private var isBusy = false
    private let service = SMAppService.daemon(plistName: RoomLink.serviceID + ".plist")

    init() { look() }

    func look() {
        #if DEBUG
        if let demo = Demo.current { state = demo == .problem ? .off : .on; return }
        #endif
        state = switch service.status {
        case .enabled: .on
        case .requiresApproval: .needsApproval
        default: .off
        }
        if state == .on { problem = nil }
    }

    func turnOn() {
        do {
            try service.register()
            problem = nil
        } catch {
            // macOS also says this when it only waits for the user.
            problem = service.status == .requiresApproval ? nil : error.localizedDescription
        }
        look()
        if state == .needsApproval { SMAppService.openSystemSettingsLoginItems() }
    }

    /// The hidden user stays, because macOS lets no service delete a user. It can't log in, and nothing is left that runs as it.
    func turnOff() async {
        do {
            let connection = RoomConnection()
            defer { connection.close() }
            try await connection.cleanUp()
            try await service.unregister()
            problem = nil
        } catch { problem = error.localizedDescription }
        look()
    }

    func checkIsOn() throws {
        look()
        guard state == .on else {
            throw SealwaxError.badSecrets("The sealed room is off. Open Sealwax and choose Turn On next to Sealed room.")
        }
    }

    /// Copies everything in, checks that it's what was approved, and only then lets the secrets go to the command.
    func run(_ request: AccessRequest, _ plan: RoomPlan, secrets: [String: Data], _ connection: Connection) async throws -> Int32 {
        try checkIsOn()
        if isBusy { try? connection.send(RunEvent.status("waiting for another command in the sealed room")) }
        while isBusy { try await Task.sleep(for: .milliseconds(200)) }
        isBusy = true
        defer { isBusy = false }
        return try await Task.detached { [child = RoomConnection()] in
            defer { child.close() }
            return try await withTaskCancellationHandler {
                try await Self.run(request, plan, secrets, connection, in: child)
            } onCancel: { child.stop() }
        }.cancellableValue
    }

    nonisolated private static func run(
        _ request: AccessRequest, _ plan: RoomPlan, _ secrets: [String: Data], _ connection: Connection, in room: RoomConnection
    ) async throws -> Int32 {
        let values = Array(secrets.values)
        // The command chooses names that are in these, so a secret could be too.
        func tell(_ text: String) { try? connection.send(RunEvent.status(Visible.text(Masker.hide(values, in: text)))) }
        do { return try await steps(request, plan, secrets, connection, in: room, tell) } catch {
            let text = error.localizedDescription, hidden = Masker.hide(values, in: text)
            throw hidden == text ? error : SealwaxError.badSecrets(hidden)
        }
    }

    nonisolated private static func steps(
        _ request: AccessRequest, _ plan: RoomPlan, _ secrets: [String: Data], _ connection: Connection, in room: RoomConnection,
        _ tell: (String) -> Void
    ) async throws -> Int32 {
        try await room.prepare()
        for entry in plan.entries {
            guard let file = FileHandle(forReadingAtPath: entry.source), try await room.takeIn(file, entry.path, isTool: entry.isTool) == entry.hash
            else { throw SealwaxError.fileChanged(Visible.text(entry.source)) }
        }
        for link in plan.links { try await room.link(link.path, to: link.target) }
        let results = plan.request.results.map { (path: $0.hasSuffix("/") ? String($0.dropLast()) : $0, isFolder: $0.hasSuffix("/")) }
        for result in results { try await room.allowResult(result.path, isFolder: result.isFolder) }
        try Task.checkCancellation()

        var variables = request.environment, input: Data?
        for secret in request.secrets {
            guard let value = secrets[secret.name] else { throw SealwaxError.protocolError }
            if let variable = secret.variable { variables[variable] = String(decoding: value, as: UTF8.self) } else { input = value }
        }
        let gate = try await SiteGate.open(for: plan.request.sites)
        defer { gate.close() }
        let values = Array(secrets.values)
        let output = MaskedStream(secrets: values) { try? connection.send(RunEvent.output($0)) }
        let errors = MaskedStream(secrets: values) { try? connection.send(RunEvent.errorOutput($0)) }
        let code = try await room.run(
            plan.command, variables: variables, proxyPort: gate.port, input: input, output: output.add, errorOutput: errors.add)
        output.finish()
        errors.finish()
        Log.write("ran \(request.id) in the sealed room exit=\(code) locked=\(Log.locked)")
        let refused = gate.refusedSites
        if !refused.isEmpty {
            tell("the sealed room blocked \(refused.joined(separator: ", ")). If the command needs it, add --site and ask again.")
        }
        let local = gate.localSites
        if !local.isEmpty { tell("\(local.joined(separator: ", ")) leads to this Mac or its own network, which the sealed room can't reach.") }
        if code == 127 { tell("the command didn't find a program. Add --tool for each one that isn't part of macOS.") }
        try Task.checkCancellation()

        var files = try RoomResults(directory: request.directory, secrets: values)
        defer { files.discard() }
        for result in results {
            if result.isFolder {
                for name in try await room.list(result.path) {
                    guard let file = try await room.result(result.path + "/" + name) else { throw SealwaxError.protocolError }
                    try files.add(file, as: result.path + "/" + name)
                }
            } else if let file = try await room.result(result.path) {
                try files.add(file, as: result.path)
            } else if code == 0 { tell("the command didn't make \(result.path)") }
        }
        try files.commit()
        try await room.finish()
        return code
    }
}

extension Task where Failure == any Error {
    /// The value, or an end of the task when whoever waits for it is cancelled.
    var cancellableValue: Success {
        get async throws { try await withTaskCancellationHandler { try await value } onCancel: { cancel() } }
    }
}

/// One room, for as long as this exists. macOS checks that the service is the one from this developer.
final class RoomConnection: @unchecked Sendable {
    private let connection = NSXPCConnection(machServiceName: RoomLink.serviceID, options: .privileged)

    init() {
        connection.remoteObjectInterface = NSXPCInterface(with: RoomService.self)
        connection.setCodeSigningRequirement(RoomLink.requirement("sealwax-room"))
        connection.resume()
    }

    func close() { connection.invalidate() }
    func stop() { (connection.remoteObjectProxy as? any RoomService)?.stop() }

    private func call<T: Sendable>(_ body: (any RoomService, @escaping @Sendable (Result<T, any Error>) -> Void) -> Void) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            let proxy = connection.remoteObjectProxyWithErrorHandler {
                Log.write("sealed room: \($0)")
                continuation.resume(throwing: SealwaxError.badSecrets("The sealed room stopped: \($0.localizedDescription)"))
            } as! any RoomService
            body(proxy) { continuation.resume(with: $0) }
        }
    }

    private static func answer<T: Sendable>(_ value: T, _ problem: String?) -> Result<T, any Error> {
        problem.map { .failure(SealwaxError.badSecrets("The sealed room: \(Visible.text($0))")) } ?? .success(value)
    }

    func prepare() async throws {
        for _ in 0..<25 {
            let (version, problem): (Int, String?) = try await call { room, end in room.prepare { end(.success(($0, $1))) } }
            guard version == RoomLink.version else {
                throw SealwaxError.badSecrets("The sealed room is still from another version of Sealwax. Try again in a minute.")
            }
            // The one before is still being emptied, or another user of this Mac has it.
            if problem == "busy" { try await Task.sleep(for: .milliseconds(200)); continue }
            return try Self.answer((), problem).get()
        }
        throw SealwaxError.badSecrets("Another user of this Mac has the sealed room. Try again later.")
    }

    func takeIn(_ file: FileHandle, _ path: String, isTool: Bool) async throws -> Data? {
        try await call { room, end in room.takeIn(file, path: path, isTool: isTool) { end(Self.answer($0, $1)) } }
    }

    func link(_ path: String, to target: String) async throws {
        try await call { room, end in room.link(path, to: target) { end(Self.answer((), $0)) } }
    }

    func allowResult(_ path: String, isFolder: Bool) async throws {
        try await call { room, end in room.allowResult(path, isFolder: isFolder) { end(Self.answer((), $0)) } }
    }

    func list(_ path: String) async throws -> [String] {
        try await call { room, end in room.list(path) { end(Self.answer($0 ?? [], $1)) } }
    }

    func result(_ path: String) async throws -> FileHandle? {
        let box: Box<FileHandle?> = try await call { room, end in room.result(path) { file, problem in end(Self.answer(Box(file), problem)) } }
        return box.value
    }

    private struct Box<T>: @unchecked Sendable {
        let value: T
        init(_ value: T) { self.value = value }
    }

    func finish() async throws { try await call { room, end in room.finish { end(Self.answer((), $0)) } } }
    func cleanUp() async throws { try await call { room, end in room.cleanUp { end(Self.answer((), $0)) } } }

    func run(
        _ command: [String], variables: [String: String], proxyPort: Int, input: Data?,
        output: @escaping @Sendable (Data) -> Void, errorOutput: @escaping @Sendable (Data) -> Void
    ) async throws -> Int32 {
        let inputPipe = Pipe(), pipes = [(Pipe(), output), (Pipe(), errorOutput)]
        let writer = inputPipe.fileHandleForWriting
        // A command that stops reading must not end the app with SIGPIPE.
        _ = fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1)
        DispatchQueue.global().async {
            if let input { try? writer.write(contentsOf: input) }
            try? writer.close()
        }
        let reading = DispatchGroup()
        for (pipe, receive) in pipes {
            let reader = pipe.fileHandleForReading
            DispatchQueue.global().async(group: reading) {
                while true {
                    let data = reader.availableData
                    if data.isEmpty { return }
                    receive(data)
                }
            }
        }
        // Ours too, or neither the writing nor the reading above would end.
        func closeOwnEnds() {
            try? inputPipe.fileHandleForReading.close()
            for (pipe, _) in pipes { try? pipe.fileHandleForWriting.close() }
        }
        defer { closeOwnEnds() }
        let code: Int32 = try await call { room, end in
            room.run(
                command, variables: variables, proxyPort: proxyPort, input: inputPipe.fileHandleForReading,
                output: pipes[0].0.fileHandleForWriting, errorOutput: pipes[1].0.fileHandleForWriting
            ) { end(Self.answer($0, $1)) }
        }
        closeOwnEnds()
        await withCheckedContinuation { done in reading.notify(queue: .global()) { done.resume() } }
        return code
    }
}

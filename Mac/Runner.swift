import Foundation
import SealwaxKit
import Security

/// Runs programs for Sealwax. Secrets go only into the child's environment.
nonisolated enum Runner {
    static func resolve(_ name: String, path: String?, directory: String) throws -> String {
        let base = URL(filePath: directory, directoryHint: .isDirectory)
        let candidates =
            name.contains("/")
            ? [URL(filePath: name, relativeTo: base)]
            : (path ?? "/usr/bin:/bin").split(separator: ":").map {
                URL(filePath: String($0), relativeTo: base).appending(path: name)
            }
        for candidate in candidates {
            let file = candidate.standardizedFileURL.path(percentEncoded: false)
            var isFolder: ObjCBool = false
            if FileManager.default.fileExists(atPath: file, isDirectory: &isFolder), !isFolder.boolValue,
                FileManager.default.isExecutableFile(atPath: file)
            { return file }
        }
        throw SealwaxError.commandNotFound(name)
    }

    /// Blocks until the command ends.
    static func run(
        _ command: [String], directory: String, environment: [String: String],
        output: @escaping @Sendable (Data) -> Void, errorOutput: @escaping @Sendable (Data) -> Void,
        started: (Process) -> Void = { _ in }
    ) throws -> Int32 {
        let process = Process()
        process.executableURL = URL(filePath: command[0])
        process.arguments = Array(command.dropFirst())
        process.currentDirectoryURL = URL(filePath: directory, directoryHint: .isDirectory)
        process.environment = environment
        process.standardInput = FileHandle.nullDevice
        let pipes = [(Pipe(), output), (Pipe(), errorOutput)]
        process.standardOutput = pipes[0].0
        process.standardError = pipes[1].0
        try process.run()
        started(process)
        let group = DispatchGroup()
        for (pipe, receive) in pipes {
            let reader = pipe.fileHandleForReading
            DispatchQueue.global().async(group: group) {
                while true {
                    let data = reader.availableData
                    if data.isEmpty { return }
                    receive(data)
                }
            }
        }
        group.wait()
        process.waitUntilExit()
        return process.terminationReason == .uncaughtSignal ? 128 + process.terminationStatus : process.terminationStatus
    }
}

/// Reads one secret from 1Password with the service account token that an approval unlocked.
nonisolated enum OnePassword {
    static let vaultPrefix = "op://Sealwax/"
    static let requirement =
        #"anchor apple generic and identifier "com.1password.op" and certificate leaf[subject.OU] = "2BUA8C4S2C""#

    /// The token goes to this program, so it must really be 1Password's.
    static func findTool() throws -> String {
        for path in ["/opt/homebrew/bin/op", "/usr/local/bin/op"] {
            let file = URL(filePath: path).resolvingSymlinksInPath()
            var code: SecStaticCode?
            var rule: SecRequirement?
            guard SecStaticCodeCreateWithPath(file as CFURL, [], &code) == errSecSuccess, let code,
                SecRequirementCreateWithString(requirement as CFString, [], &rule) == errSecSuccess,
                SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), rule) == errSecSuccess
            else { continue }
            return file.path(percentEncoded: false)
        }
        throw SealwaxError.secretUnavailable("1Password's op tool wasn't found.")
    }

    static func read(_ reference: String, token: Data) throws -> Data {
        let collected = Collector(), errors = Collector()
        let status = try Runner.run(
            [findTool(), "read", "--no-newline", reference], directory: "/",
            environment: [
                "HOME": NSHomeDirectory(), "PATH": "/usr/bin:/bin",
                "OP_SERVICE_ACCOUNT_TOKEN": String(decoding: token, as: UTF8.self),
            ],
            output: collected.add, errorOutput: errors.add)
        guard status == 0, !collected.data.isEmpty else {
            throw SealwaxError.secretUnavailable(
                String(decoding: errors.data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return collected.data
    }
}

nonisolated final class Collector: @unchecked Sendable {
    private let lock = NSLock()
    private var storage = Data()
    var data: Data { lock.withLock { storage } }
    func add(_ more: Data) { lock.withLock { storage.append(more) } }
}

/// The running command, or a note that it must not start.
nonisolated final class ChildProcess: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?
    private var stopped = false
    func set(_ process: Process) {
        lock.withLock {
            self.process = process
            if stopped { process.terminate() }
        }
    }
    func stop() {
        lock.withLock {
            stopped = true
            if let process, process.isRunning { process.terminate() }
        }
    }
}

/// A masker that two threads can't use at once.
nonisolated final class MaskedStream: @unchecked Sendable {
    private let lock = NSLock()
    private var masker: Masker
    private let send: @Sendable (Data) -> Void
    init(secret: Data, send: @escaping @Sendable (Data) -> Void) {
        masker = Masker(secret: secret)
        self.send = send
    }
    func add(_ data: Data) { emit(lock.withLock { masker.mask(data) }) }
    func finish() { emit(lock.withLock { masker.finish() }) }
    private func emit(_ data: Data) { if !data.isEmpty { send(data) } }
}

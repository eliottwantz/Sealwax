#if os(macOS)
import Foundation

/// Runs programs for Sealwax. Secrets go only into the child's environment or its standard input.
public enum Runner {
    /// What every command gets. The caller's own variables could change what an approved command does, so they are
    /// dropped, and `--env` adds some back where the user can see them. System folders come first in the path, because
    /// other programs can write to the rest. Xcode's tools in `/usr/bin`, such as `git`, start whatever a cache in the
    /// user's temporary folder says, and any program can write that cache. `xcrun_nocache` makes them look for themselves.
    public static var baseEnvironment: [String: String] {
        [
            "HOME": NSHomeDirectory(), "USER": NSUserName(), "LOGNAME": NSUserName(), "SHELL": "/bin/zsh",
            "TMPDIR": NSTemporaryDirectory(), "LANG": "en_US.UTF-8",
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
            "xcrun_nocache": "1",
        ]
    }

    public static func resolve(_ name: String, path: String?, directory: String) throws -> String {
        // Joined as text, because `link/..` isn't always the folder that it looks like.
        func absolute(_ path: String) -> String { path.hasPrefix("/") ? path : directory + "/" + path }
        let candidates =
            name.contains("/")
            ? [absolute(name)]
            : (path ?? "/usr/bin:/bin").split(separator: ":").map { absolute(String($0)) + "/" + name }
        for file in candidates {
            var isFolder: ObjCBool = false
            if FileManager.default.fileExists(atPath: file, isDirectory: &isFolder), !isFolder.boolValue,
                FileManager.default.isExecutableFile(atPath: file)
            { return file }
        }
        throw SealwaxError.commandNotFound(name)
    }

    /// Blocks until the command ends. `input` is all that the command can read on standard input.
    public static func run(
        _ command: [String], directory: String, environment: [String: String], input: Data?,
        output: @escaping @Sendable (Data) -> Void, errorOutput: @escaping @Sendable (Data) -> Void,
        child: ChildProcess = ChildProcess()
    ) throws -> Int32 {
        let process = Process()
        process.executableURL = URL(filePath: command[0])
        process.arguments = Array(command.dropFirst())
        process.currentDirectoryURL = URL(filePath: directory, directoryHint: .isDirectory)
        process.environment = environment
        let inputPipe = input.map { _ in Pipe() }
        process.standardInput = inputPipe ?? FileHandle.nullDevice
        let pipes = [(Pipe(), output), (Pipe(), errorOutput)]
        process.standardOutput = pipes[0].0
        process.standardError = pipes[1].0
        try process.run()
        child.set(process)
        if let input, let inputPipe {
            // Closed here, so that writing ends when the command does, even if it never reads.
            try? inputPipe.fileHandleForReading.close()
            let writer = inputPipe.fileHandleForWriting
            // A command that stops reading must not end the app with SIGPIPE.
            _ = fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1)
            DispatchQueue.global().async {
                try? writer.write(contentsOf: input)
                try? writer.close()
            }
        }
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
        // First the output, which a helper such as `tee` may still be writing after the command itself ended.
        group.wait()
        process.waitUntilExit()
        child.finish()
        return process.terminationReason == .uncaughtSignal ? 128 + process.terminationStatus : process.terminationStatus
    }
}

/// The running command, or a note that it must not start.
public final class ChildProcess: @unchecked Sendable {
    private let lock = NSLock()
    private var group: pid_t?
    private var stopped = false
    private var ended = false
    private let patience: TimeInterval

    /// `patience` is how long a command may take to clean up after it's told to stop.
    public init(patience: TimeInterval = 5) { self.patience = patience }

    func set(_ process: Process) {
        lock.withLock {
            // macOS starts each command in a group of its own, which also has what the command starts.
            let id = process.processIdentifier
            group = getpgid(id) == id ? id : nil
            if stopped { terminate() }
        }
    }

    public func stop() {
        lock.withLock {
            guard !stopped else { return }
            stopped = true
            terminate()
        }
    }

    /// Nothing that the command left running may keep the secret. A program that starts its own group gets away.
    func finish() {
        lock.withLock {
            signal(SIGKILL)
            ended = true
        }
    }

    private func terminate() {
        guard group != nil else { return }
        signal(SIGTERM)
        DispatchQueue.global().asyncAfter(deadline: .now() + patience) { self.lock.withLock { self.signal(SIGKILL) } }
    }

    private func signal(_ signal: Int32) {
        // After the end, the number could belong to another program.
        if let group, !ended { kill(-group, signal) }
    }
}

/// A masker that two threads can't use at once.
public final class MaskedStream: @unchecked Sendable {
    private let lock = NSLock()
    private var masker: Masker
    private let send: @Sendable (Data) -> Void
    public init(secrets: [Data], send: @escaping @Sendable (Data) -> Void) {
        masker = Masker(secrets: secrets)
        self.send = send
    }
    public func add(_ data: Data) { emit(lock.withLock { masker.mask(data) }) }
    public func finish() { emit(lock.withLock { masker.finish() }) }
    private func emit(_ data: Data) { if !data.isEmpty { send(data) } }
}
#endif

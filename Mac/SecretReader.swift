import Foundation
import SealwaxKit
import Security

/// Reads secrets from 1Password with the service account token that an approval unlocked.
///
/// The token must not reach any other program. It goes through a pipe to a helper inside this app, and only once macOS
/// confirms that the running process is that helper.
enum SecretReader {
    private struct Question: Encodable {
        let token: String
        let references: [String]
    }

    private struct Reply: Decodable {
        var secrets: [Data]?
        var error: String?
    }

    static func read(_ references: [String], token: Data) throws -> [Data] {
        let helper = try Helper()
        let question = try JSONEncoder().encode(
            Question(token: String(decoding: token, as: UTF8.self), references: references))
        guard let output = try? helper.ask(question), let reply = try? JSONDecoder().decode(Reply.self, from: output)
        else { throw SealwaxError.secretUnavailable("the helper stopped without an answer.") }
        guard let secrets = reply.secrets, secrets.count == references.count, !secrets.contains(where: \.isEmpty)
        else { throw SealwaxError.secretUnavailable(reply.error ?? "it's empty.") }
        return secrets
    }
}

/// One run of the helper. It is checked while it can't have done anything yet.
private final class Helper {
    private let pid: pid_t
    private let input: FileHandle, output: FileHandle
    private var ended = false

    init() throws {
        let path = Bundle.main.bundleURL.appending(path: "Contents/Helpers/sealwax-secrets").path(percentEncoded: false)
        let toHelper = Pipe(), fromHelper = Pipe()
        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_adddup2(&actions, toHelper.fileHandleForReading.fileDescriptor, 0)
        posix_spawn_file_actions_adddup2(&actions, fromHelper.fileHandleForWriting.fileDescriptor, 1)
        posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0)
        posix_spawn_file_actions_addchdir(&actions, "/")
        var attributes: posix_spawnattr_t?
        posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_START_SUSPENDED | POSIX_SPAWN_CLOEXEC_DEFAULT))
        var arguments: [UnsafeMutablePointer<CChar>?] = [strdup(path), nil]
        defer { free(arguments[0]) }
        // No variables at all: they could send the helper's traffic elsewhere.
        var environment: [UnsafeMutablePointer<CChar>?] = [nil]
        var pid: pid_t = 0
        guard posix_spawn(&pid, path, &actions, &attributes, &arguments, &environment) == 0 else {
            throw SealwaxError.secretUnavailable("the helper is missing. Install Sealwax again.")
        }
        self.pid = pid
        input = toHelper.fileHandleForWriting
        output = fromHelper.fileHandleForReading
        do {
            try Self.verify(pid)
            guard kill(pid, SIGCONT) == 0 else { throw POSIXError(.ESRCH) }
        } catch {
            stop()
            Log.write("helper refused: \(error)")
            throw SealwaxError.secretUnavailable("the helper isn't genuine. Install Sealwax again.")
        }
    }

    deinit { stop() }

    /// The question ends with the end of the input.
    func ask(_ question: Data) throws -> Data {
        // A helper that died must not end the app with SIGPIPE.
        _ = fcntl(input.fileDescriptor, F_SETNOSIGPIPE, 1)
        try input.write(contentsOf: question)
        try input.close()
        let answer = try output.readToEnd() ?? Data()
        stop()
        return answer
    }

    private func stop() {
        guard !ended else { return }
        ended = true
        kill(pid, SIGKILL)
        var status: Int32 = 0
        while waitpid(pid, &status, 0) < 0, errno == EINTR {}
    }

    /// The audit token stops being valid when a process turns into another program. So this can't be fooled by a
    /// program that keeps the pipe in a copy of itself and then becomes the real helper.
    private static func verify(_ pid: pid_t) throws {
        var port = mach_port_name_t()
        try check(task_name_for_pid(mach_task_self_, pid, &port))
        defer { mach_port_deallocate(mach_task_self_, port) }
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
        try check(withUnsafeMutablePointer(to: &token) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(port, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        })
        let data = withUnsafeBytes(of: &token) { Data($0) }
        var code: SecCode?, rule: SecRequirement?
        try check(SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: data] as CFDictionary, [], &code))
        try check(SecRequirementCreateWithString(try requirement() as CFString, [], &rule))
        guard let code else { throw POSIXError(.ESRCH) }
        try check(SecCodeCheckValidity(code, [], rule))
    }

    /// The same team as this app, whichever that is.
    private static func requirement() throws -> String {
        var me: SecCode?, onDisk: SecStaticCode?, info: CFDictionary?
        try check(SecCodeCopySelf([], &me))
        guard let me else { throw POSIXError(.ESRCH) }
        try check(SecCodeCopyStaticCode(me, [], &onDisk))
        guard let onDisk else { throw POSIXError(.ESRCH) }
        try check(SecCodeCopySigningInformation(onDisk, SecCSFlags(rawValue: kSecCSSigningInformation), &info))
        guard let team = (info as? [CFString: Any])?[kSecCodeInfoTeamIdentifier] as? String else { throw POSIXError(.EPERM) }
        return #"anchor apple generic and certificate leaf[subject.OU] = "\#(team)" and identifier "\#(Identity.id).secrets""#
    }

    private static func check(_ status: Int32) throws {
        guard status == 0 else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
    }
}

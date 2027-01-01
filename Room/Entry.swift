import Darwin
import Foundation

/// How the command starts. The service starts this program again as root with no variables and no arguments of the
/// command. It reads them from a pipe, becomes the hidden user for good, and then turns into the command.
struct Entry: Codable {
    static let flag = "--enter", endFlag = "--end", descriptor: Int32 = 3
    var uid: uid_t, gid: gid_t
    var folder: String
    /// Of `sandbox-exec`, which has the rules and the command.
    var arguments: [String]
    var variables: [String: String]

    /// Ends everything of the hidden user, as that user, because then macOS does it in one step. One process at a time would
    /// lose against a command that keeps starting copies of itself. They can't stop this one: the sandbox forbids it.
    static func end(_ uid: uid_t, _ gid: gid_t) -> Never {
        var group = gid
        // As root, `kill(-1)` would end the whole Mac.
        guard getuid() == 0, (1..<500).contains(uid), (1..<500).contains(gid), setgroups(1, &group) == 0, setgid(gid) == 0, setuid(uid) == 0,
            getuid() == uid, geteuid() == uid, setuid(0) != 0, seteuid(0) != 0
        else { _exit(121) }
        let end = Date.now + 5
        while Date.now < end { if kill(-1, SIGKILL) != 0 { _exit(0) } }
        _exit(1)
    }

    static func enter() -> Never {
        let pipe = FileHandle(fileDescriptor: descriptor)
        guard getuid() == 0, let data = try? pipe.readToEnd(), let entry = try? JSONDecoder().decode(Entry.self, from: data),
            entry.uid > 0, entry.gid > 0
        else { _exit(120) }
        close(descriptor)
        var none = rlimit(rlim_cur: 0, rlim_max: 0), some = rlimit(rlim_cur: 1000, rlim_max: 1000), group = entry.gid
        guard setrlimit(RLIMIT_CORE, &none) == 0, setrlimit(RLIMIT_NPROC, &some) == 0, setgroups(1, &group) == 0, setgid(group) == 0,
            setuid(entry.uid) == 0, setuid(0) != 0, seteuid(0) != 0, chdir(entry.folder) == 0
        else { _exit(121) }
        umask(0o077)
        var arguments = entry.arguments.map { strdup($0) } + [nil]
        var variables = entry.variables.map { strdup("\($0)=\($1)") } + [nil]
        execve("/usr/bin/sandbox-exec", &arguments, &variables)
        _exit(122)
    }
}

import Darwin
import Foundation

/// The user that commands in the room run as. It can't log in, and no other program on this Mac runs as it, so nothing of
/// the user's own can read its memory or its variables, or stop it.
struct HiddenUser {
    let uid: uid_t, gid: gid_t

    static func find() throws -> HiddenUser? {
        guard let user = getpwnam(RoomLink.userName)?.pointee else { return nil }
        // Another account of that name must not run anything.
        guard (1..<500).contains(user.pw_uid), (1..<500).contains(user.pw_gid), String(cString: user.pw_shell) == "/usr/bin/false",
            String(cString: user.pw_dir) == "/var/empty"
        else { throw RoomError("another account on this Mac is called \(RoomLink.userName)") }
        return HiddenUser(uid: user.pw_uid, gid: user.pw_gid)
    }

    static func findOrMake() throws -> HiddenUser {
        if let user = try find() { return user }
        guard let id = (400..<500).first(where: { getpwuid(uid_t($0)) == nil && getgrgid(gid_t($0)) == nil }) else {
            throw RoomError("this Mac has no free user number")
        }
        let group = "/Groups/" + RoomLink.userName, user = "/Users/" + RoomLink.userName
        for values in [
            [group], [group, "PrimaryGroupID", "\(id)"], [group, "Password", "*"], [user], [user, "RealName", RoomLink.userName],
            [user, "NFSHomeDirectory", "/var/empty"], [user, "UserShell", "/usr/bin/false"], [user, "Password", "*"],
            [user, "IsHidden", "1"], [user, "PrimaryGroupID", "\(id)"],
            // Last, because it's no account without this. If making it stops before, the next try goes on.
            [user, "UniqueID", "\(id)"],
        ] { try dscl(["-create"] + values) }
        guard let made = try find() else { throw RoomError("macOS didn't make the hidden user") }
        return made
    }

    func remove() throws {
        try stopAll()
        try Self.dscl(["-delete", "/Users/" + RoomLink.userName])
        try Self.dscl(["-delete", "/Groups/" + RoomLink.userName])
    }

    private static func dscl(_ arguments: [String]) throws {
        let process = Process(), output = Pipe()
        process.executableURL = URL(filePath: "/usr/bin/dscl")
        process.arguments = ["."] + arguments
        process.environment = [:]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = output
        try process.run()
        let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw RoomError("can't set up the hidden user: \(text.prefix(200))") }
    }

    private var processes: Set<pid_t> {
        var found = Set<pid_t>()
        for kind in [UInt32(PROC_UID_ONLY), UInt32(PROC_RUID_ONLY)] {
            var pids = [pid_t](repeating: 0, count: 8192)
            let size = proc_listpids(kind, uid, &pids, Int32(pids.count * MemoryLayout<pid_t>.size))
            found.formUnion(pids.prefix(max(0, Int(size)) / MemoryLayout<pid_t>.size).filter { $0 > 1 })
        }
        return found
    }

    func signalAll(_ signal: Int32) { for pid in processes { kill(pid, signal) } }

    /// Ends everything of this user.
    func stopAll(patience: TimeInterval = 0) throws {
        let end = Date.now + patience
        while Date.now < end, !processes.isEmpty { usleep(5000) }
        for _ in 0..<10 {
            if processes.isEmpty { return }
            let helper = Process()
            helper.executableURL = URL(filePath: try OwnCopy.use())
            helper.arguments = [Entry.endFlag, "\(uid)", "\(gid)"]
            helper.environment = [:]
            (helper.standardInput, helper.standardOutput, helper.standardError) = (FileHandle.nullDevice, FileHandle.nullDevice, FileHandle.nullDevice)
            try helper.run()
            helper.waitUntilExit()
            // One that just ended can be listed for a moment.
            for _ in 0..<20 where !processes.isEmpty { usleep(2000) }
        }
        throw RoomError("a program in the room can't be stopped")
    }
}

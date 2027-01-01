import Darwin
import Foundation
import Security

@_silgen_name("csops") private func csops(_ pid: pid_t, _ operation: UInt32, _ data: UnsafeMutableRawPointer, _ size: Int) -> Int32

/// This program, where only root can change it. The one in the app belongs to the user, so any of their programs could put
/// another in its place, and root must never start that.
enum OwnCopy {
    private static let folder = "/private/var/db/" + RoomLink.serviceID + ".own"
    private static let path = folder + "/sealwax-room"
    nonisolated(unsafe) private static var isMade = false

    /// Made once by each process of the service. Only on the room's queue.
    static func use() throws -> String {
        if !isMade {
            try make()
            isMade = true
        }
        return path
    }

    static func remove() throws {
        isMade = false
        try Folder.remove(folder)
    }

    private static func make() throws {
        try Folder.remove(folder)
        guard mkdir(folder, 0o700) == 0, chown(folder, 0, 0) == 0 else { throw RoomError.system("can't keep its own program") }
        // What macOS checked when it started this process, and not what is in the app now.
        var hash = [UInt8](repeating: 0, count: 20)
        let isKnown = csops(getpid(), 5 /* CS_OPS_CDHASH */, &hash, hash.count) == 0
        guard isKnown, let original = Bundle.main.executablePath else { throw RoomError("can't check its own signature") }
        let from = open(original, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard from >= 0 else { throw RoomError.system("can't read its own program") }
        defer { close(from) }
        let to = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o700)
        guard to >= 0 else { throw RoomError.system("can't copy its own program") }
        let isCopied = fcopyfile(from, to, nil, copyfile_flags_t(COPYFILE_DATA)) == 0 && fchown(to, 0, 0) == 0 && fchmod(to, 0o700) == 0
        close(to)
        var code: SecStaticCode?, requirement: SecRequirement?
        let same = "cdhash H\"\(hash.map { String(format: "%02x", $0) }.joined())\"" as CFString
        guard isCopied, SecRequirementCreateWithString(same, [], &requirement) == errSecSuccess, let requirement,
            SecStaticCodeCreateWithPath(URL(filePath: path) as CFURL, [], &code) == errSecSuccess, let code,
            SecStaticCodeCheckValidity(code, [SecCSFlags(rawValue: kSecCSStrictValidate), .noNetworkAccess], requirement) == errSecSuccess
        else {
            unlink(path)
            throw RoomError("Sealwax was changed or updated just now. Try again in a minute")
        }
    }
}

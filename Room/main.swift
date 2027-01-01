import Darwin
import Foundation

if CommandLine.arguments.dropFirst().first == Entry.flag { Entry.enter() }
if CommandLine.arguments.count == 4, CommandLine.arguments[1] == Entry.endFlag, let uid = uid_t(CommandLine.arguments[2]),
    let gid = gid_t(CommandLine.arguments[3])
{ Entry.end(uid, gid) }

signal(SIGPIPE, SIG_IGN)
umask(0o077)
guard getuid() == 0 else {
    FileHandle.standardError.write(Data("This is part of Sealwax, and macOS starts it.\n".utf8))
    exit(1)
}

let room = Room()
let reports = CrashReports()
let listener = NSXPCListener(machServiceName: RoomLink.serviceID)
listener.setConnectionCodeSigningRequirement(RoomLink.requirement(RoomLink.appID))
listener.delegate = room
listener.resume()
room.start()
dispatchMain()

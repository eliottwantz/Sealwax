import Foundation

/// What the app and the sealed room's service say to each other. The service runs as root, so it stays small: it has no
/// SealwaxKit, it never opens a path that it was given, and everything it makes is in one folder of its own.
@objc protocol RoomService {
    /// Makes an empty room for this connection. Only one can have it at a time.
    func prepare(reply: @escaping @Sendable (Int, String?) -> Void)
    /// Copies an open file in, and returns the SHA-256 of the copy. `path` is a place in `project/`, or a name in `tools/`.
    func takeIn(_ file: FileHandle, path: String, isTool: Bool, reply: @escaping @Sendable (Data?, String?) -> Void)
    func link(_ path: String, to target: String, reply: @escaping @Sendable (String?) -> Void)
    /// Lets the command write this file or folder in `project/`.
    func allowResult(_ path: String, isFolder: Bool, reply: @escaping @Sendable (String?) -> Void)
    /// Once for each room. Answers when nothing of the command is left.
    func run(
        _ command: [String], variables: [String: String], proxyPort: Int, input: FileHandle, output: FileHandle, errorOutput: FileHandle,
        reply: @escaping @Sendable (Int32, String?) -> Void)
    /// Asks the command to end, and ends it after 5 seconds.
    func stop()
    /// The files in a result folder, from that folder. Nil if it isn't there.
    func list(_ path: String, reply: @escaping @Sendable ([String]?, String?) -> Void)
    func result(_ path: String, reply: @escaping @Sendable (FileHandle?, String?) -> Void)
    /// Empties the room. The end of the connection does too.
    func finish(reply: @escaping @Sendable (String?) -> Void)
    /// For when the user turns the room off.
    func removeUser(reply: @escaping @Sendable (String?) -> Void)
}

enum RoomLink {
    #if DEBUG
    static let appID = "com.develiott.Sealwax.dev", userName = "SealwaxDev"
    #else
    static let appID = "com.develiott.Sealwax", userName = "Sealwax"
    #endif
    static let serviceID = appID + ".room"
    /// Goes up when this protocol or the safety of the service changes, because an old service may still run right after an update.
    static let version = 2
    static let folder = "/private/var/db/" + serviceID

    /// Only programs that the developer of Sealwax signed, and only this one of them.
    static func requirement(_ id: String) -> String {
        #if DEBUG
        let kind = ""
        #else
        // Developer ID, which only the released app has. The certificates for trying things out are easier to get at.
        let kind = " and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
        #endif
        return "anchor apple generic\(kind) and certificate leaf[subject.OU] = \"TU3N92HFXF\" and identifier \"\(id)\""
    }
}

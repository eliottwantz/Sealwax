import AppKit
import SealwaxKit
import ServiceManagement

/// Starting at login, the `sealwax` command, and running only once.
@MainActor @Observable
final class Installation {
    private(set) var startsAtLogin = SMAppService.mainApp.status == .enabled
    private(set) var hasCommand = Installation.commandIsCurrent
    private(set) var problem: String?

    static let command = URL.homeDirectory.appending(path: ".local/bin/sealwax")
    static let tool = Bundle.main.bundleURL.appending(path: "Contents/Helpers/sealwax")

    private static var commandIsCurrent: Bool {
        (try? FileManager.default.destinationOfSymbolicLink(atPath: command.path(percentEncoded: false)))
            == tool.path(percentEncoded: false)
    }

    func setStartsAtLogin(_ on: Bool) {
        attempt { on ? try SMAppService.mainApp.register() : try SMAppService.mainApp.unregister() }
        startsAtLogin = SMAppService.mainApp.status == .enabled
        if on, SMAppService.mainApp.status == .requiresApproval {
            problem = "Allow Sealwax in System Settings › General › Login Items."
        }
    }

    /// Links to the tool inside this app. Replaces only an older link to a Sealwax app, never anything else.
    func installCommand() {
        attempt {
            let path = Self.command.path(percentEncoded: false), files = FileManager.default
            try files.createDirectory(
                at: Self.command.deletingLastPathComponent(), withIntermediateDirectories: true)
            if let old = try? files.destinationOfSymbolicLink(atPath: path),
                old.hasSuffix("/Sealwax.app/Contents/Helpers/sealwax")
            { try files.removeItem(atPath: path) }
            try files.createSymbolicLink(
                atPath: path, withDestinationPath: Self.tool.path(percentEncoded: false))
        }
        hasCommand = Self.commandIsCurrent
    }

    private func attempt(_ body: () throws -> Void) {
        do {
            try body()
            problem = nil
        } catch { problem = error.localizedDescription }
    }

    /// Two copies would take each other's requests, so the second one quits.
    static func quitIfAlreadyRunning() {
        let folder = Connection.socketURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(
            at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // Stays open, and locked, until the app quits. Commands the app starts don't inherit it.
        let lock = open(
            folder.appending(path: "lock").path(percentEncoded: false), O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard lock >= 0, flock(lock, LOCK_EX | LOCK_NB) != 0 else { return }
        let alert = NSAlert()
        alert.messageText = "Sealwax is already running"
        alert.informativeText = "Quit the other copy from its menu bar icon first."
        NSApplication.shared.activate()
        alert.runModal()
        exit(0)
    }
}

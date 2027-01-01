import Darwin
import Foundation

/// macOS writes one when a command crashes, and the secret can be in it. Administrators can read those, so each one of the
/// hidden user goes as soon as it's there. Only on the queue.
final class CrashReports: @unchecked Sendable {
    private let queue: DispatchQueue
    private let folder: Folder
    private let source: any DispatchSourceFileSystemObject

    /// Watches until the service ends, which is later than macOS needs for a report.
    init?() {
        guard let folder = try? Folder("/Library/Logs/DiagnosticReports") else { return nil }
        self.folder = folder
        queue = DispatchQueue(label: "crash reports")
        source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: folder.descriptor, eventMask: .write, queue: queue)
        source.setEventHandler { [weak self] in
            self?.delete()
            // The name can be there before the text.
            self?.deleteSoon()
        }
        source.resume()
        // From before, if the service was stopped.
        queue.async { self.delete() }
    }

    private func deleteSoon() {
        for delay in [0.1, 0.5, 2] { queue.asyncAfter(deadline: .now() + delay) { self.delete() } }
    }

    private func delete() {
        guard let user = try? HiddenUser.find(), let names = try? folder.names(),
            let mark = try? Regex("\"userID\"\\s*:\\s*\(user.uid)\\b")
        else { return }
        for name in names where name.hasSuffix(".ips") {
            let file = openat(folder.descriptor, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard file >= 0 else { continue }
            let handle = FileHandle(fileDescriptor: file, closeOnDealloc: true)
            var info = stat()
            guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_mtimespec.tv_sec > time(nil) - 86400,
                let data = try? handle.read(upToCount: 1 << 16), String(decoding: data, as: UTF8.self).contains(mark)
            else { continue }
            unlinkat(folder.descriptor, name, 0)
        }
    }
}

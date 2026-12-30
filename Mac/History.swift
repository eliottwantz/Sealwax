import Foundation
import SealwaxKit
import SwiftUI

/// One finished request. Never holds a secret.
struct HistoryEntry: Codable, Identifiable {
    enum Outcome: String, Codable { case ran, denied, expired, stopped, failed }

    var id: UUID
    var date: Date
    var secrets: [SecretUse]
    var command: String
    var directory: String
    var outcome: Outcome
    /// The device that approved or denied.
    var device: String?
    var exitCode: Int32?
    var reason: String?
}

/// Every use and every refused request, kept on this Mac only.
@MainActor @Observable
final class History {
    /// Newest first.
    private(set) var entries: [HistoryEntry] = []
    private static let url = URL.applicationSupportDirectory.appending(path: "Sealwax/history.jsonl")
    private static let limit = 1000

    init() {
        let lines = (try? Data(contentsOf: Self.url))?.split(separator: 10) ?? []
        entries = lines.suffix(Self.limit).reversed().compactMap {
            try? JSONDecoder().decode(HistoryEntry.self, from: Data($0))
        }
    }

    #if DEBUG
    init(demo: [HistoryEntry]) { entries = demo }
    #endif

    func add(_ entry: HistoryEntry) {
        entries.insert(entry, at: 0)
        if entries.count > Self.limit { entries.removeLast() }
        guard let line = try? JSONEncoder().encode(entry) + Data([10]) else { return }
        AppendOnlyFile.append(line, to: Self.url)
    }
}

enum AppendOnlyFile {
    static func append(_ data: Data, to url: URL) {
        if let file = try? FileHandle(forWritingTo: url) {
            _ = try? file.seekToEnd()
            try? file.write(contentsOf: data)
        } else {
            FileManager.default.createFile(
                atPath: url.path(percentEncoded: false), contents: data, attributes: [.posixPermissions: 0o600])
        }
    }
}

extension HistoryEntry {
    var summary: String {
        switch outcome {
        case .ran where exitCode == 0: "Approved with \(device ?? "?")"
        case .ran: "Approved with \(device ?? "?"), then the command failed (exit \(exitCode ?? 0))"
        case .denied: "Denied on \(device ?? "?")"
        case .expired: "Nobody answered"
        case .stopped: "Stopped before it finished"
        case .failed: reason ?? "Failed"
        }
    }

    var symbol: String {
        switch outcome {
        case .ran: exitCode == 0 ? "checkmark.circle.fill" : "exclamationmark.circle.fill"
        case .denied: "xmark.circle.fill"
        case .expired, .stopped: "clock.fill"
        case .failed: "exclamationmark.triangle.fill"
        }
    }

    var color: Color {
        switch outcome {
        case .ran: exitCode == 0 ? .green : .orange
        case .denied: .red
        case .expired, .stopped: .secondary
        case .failed: .orange
        }
    }
}

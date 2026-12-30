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

struct HistoryView: View {
    let history: History

    var body: some View {
        List(history.entries) { entry in
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Image(systemName: entry.symbol).foregroundStyle(entry.color)
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(entry.secrets.map(\.name).joined(separator: ", ")).font(.headline)
                        Spacer()
                        Text(entry.date, format: .dateTime.day().month().hour().minute())
                            .foregroundStyle(.secondary)
                    }
                    Text(entry.command).font(.callout.monospaced()).lineLimit(3)
                    Text("\(entry.summary) · \(entry.directory)").font(.footnote).foregroundStyle(.secondary)
                }
                .textSelection(.enabled)
            }
            .padding(.vertical, 4)
        }
        .overlay {
            if history.entries.isEmpty { ContentUnavailableView("No requests yet", systemImage: "seal") }
        }
        .frame(minWidth: 480, minHeight: 320)
    }
}

extension HistoryEntry {
    var summary: String {
        switch outcome {
        case .ran: "Approved with \(device ?? "?"), exit \(exitCode ?? 0)"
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

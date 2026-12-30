import SealwaxKit
import SwiftUI

struct HistoryView: View {
    let history: History
    @State private var search = ""

    var body: some View {
        List {
            ForEach(days, id: \.day) { day in
                Section(title(day.day)) {
                    ForEach(day.entries) { HistoryRow(entry: $0) }
                }
            }
        }
        .searchable(text: $search, prompt: "Secret, command or folder")
        .overlay {
            if history.entries.isEmpty {
                VStack(spacing: 14) {
                    SealImage(size: 84)
                    Text("No requests yet").font(.title2.bold())
                    Text("Every use of a secret, and every refusal, is listed here. Only this Mac keeps the list.")
                        .foregroundStyle(.secondary).multilineTextAlignment(.center).frame(maxWidth: 320)
                }
            } else if days.isEmpty {
                ContentUnavailableView.search(text: search)
            }
        }
        .frame(minWidth: 480, minHeight: 320)
    }

    private func title(_ day: Date) -> String {
        if Calendar.current.isDateInToday(day) { return "Today" }
        if Calendar.current.isDateInYesterday(day) { return "Yesterday" }
        return day.formatted(.dateTime.weekday(.wide).day().month(.wide))
    }

    private var days: [(day: Date, entries: [HistoryEntry])] {
        let found = search.isEmpty ? history.entries : history.entries.filter { entry in
            (entry.secrets.map(\.name) + [entry.command, entry.directory])
                .contains { $0.localizedStandardContains(search) }
        }
        return Dictionary(grouping: found) { Calendar.current.startOfDay(for: $0.date) }
            .sorted { $0.key > $1.key }.map { (day: $0.key, entries: $0.value) }
    }
}

private struct HistoryRow: View {
    let entry: HistoryEntry

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Image(systemName: entry.symbol).foregroundStyle(entry.color).font(.title3)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline) {
                    Text(entry.secrets.map(\.name).joined(separator: ", ")).font(.headline)
                    Spacer()
                    Text(entry.date, style: .time).foregroundStyle(.secondary).monospacedDigit()
                }
                Text(entry.summary)
                Text(entry.command).font(.callout.monospaced()).foregroundStyle(.secondary).lineLimit(3)
                    .help(entry.command)
                Text(entry.directory).font(.callout).foregroundStyle(.secondary)
            }
            .textSelection(.enabled)
        }
        .padding(.vertical, 6)
    }
}

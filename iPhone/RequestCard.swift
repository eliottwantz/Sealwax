import SealwaxKit
import SwiftUI

/// One request. The buttons come after the whole command, so a long one can't be approved without scrolling past it.
struct RequestCard: View {
    let incoming: IncomingRequest
    let approver: Approver
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let request = incoming.request
        VStack(alignment: .leading, spacing: 20) {
            VStack(alignment: .leading, spacing: 14) {
                ForEach(request.secrets, id: \.variable) { SecretRow(secret: $0) }
            }
            VStack(alignment: .leading, spacing: 8) {
                Text("Command").font(.footnote).foregroundStyle(.secondary)
                Text(request.displayCommand)
                    .font(.callout.monospaced()).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(14)
                    .background(Color(.tertiarySystemGroupedBackground), in: .rect(cornerRadius: 14))
            }
            VStack(alignment: .leading, spacing: 10) {
                Detail("Folder") { Text(request.directory) }
                Detail("Mac") { Text(request.macName) }
                if !request.files.isEmpty {
                    Detail("Locked files") {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(request.files, id: \.path) { Text($0.path) }
                            Text("Won't run if changed").foregroundStyle(.secondary)
                        }
                    }
                }
                Detail("Asked") { Text("\(request.createdAt, style: .relative) ago") }
                Detail("Expires") { Text(request.expiresAt, style: .time) }
            }
            buttons
        }
        .padding(20)
        .background(Color(.secondarySystemGroupedBackground), in: .rect(cornerRadius: 28))
    }

    private var buttons: some View {
        let answering = approver.answering?.id == incoming.id ? approver.answering : nil
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(spacing: 12)) : AnyLayout(HStackLayout(spacing: 12))
        return layout {
            Button { Task { await approver.deny(incoming) } } label: {
                BusyLabel(title: "Deny", busy: answering?.approved == false)
            }
            .buttonStyle(QuietButtonStyle())
            Button { Task { await approver.approve(incoming) } } label: {
                BusyLabel(title: "Approve", symbol: "faceid", busy: answering?.approved == true)
            }
            .buttonStyle(MainButtonStyle())
        }
    }
}

private struct SecretRow: View {
    let secret: SecretUse

    var body: some View {
        // "Item/field" or "Item/section/field". Every part is shown.
        let parts = secret.name.split(separator: "/", maxSplits: 1)
        VStack(alignment: .leading, spacing: 4) {
            Text(parts.first ?? "").font(.title3.bold())
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 6) { usage(parts) }.lineLimit(1)
                VStack(alignment: .leading, spacing: 2) { usage(parts) }
            }
            .font(.subheadline).foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder private func usage(_ parts: [Substring]) -> some View {
        if parts.count > 1 { Text(parts[1]) }
        Text("as \(Text("$" + secret.variable).monospaced())")
    }
}

private struct Detail<Value: View>: View {
    let title: LocalizedStringKey
    let value: Value
    @Environment(\.dynamicTypeSize) private var typeSize
    @ScaledMetric(relativeTo: .subheadline) private var titleWidth = 92

    init(_ title: LocalizedStringKey, @ViewBuilder value: () -> Value) {
        self.title = title
        self.value = value()
    }

    var body: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
            : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 8))
        layout {
            Text(title).foregroundStyle(.secondary)
                .frame(width: typeSize.isAccessibilitySize ? nil : titleWidth, alignment: .leading)
            value.frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.subheadline)
        .accessibilityElement(children: .combine)
    }
}

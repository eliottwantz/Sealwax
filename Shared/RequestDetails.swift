import SealwaxKit
import SwiftUI

/// What a request would do, the same on both devices: the secrets, the whole command, then where it runs.
struct RequestDetails: View {
    let request: AccessRequest
    var showsMac = false

    var body: some View {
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
                    .background(.fill.tertiary, in: .rect(cornerRadius: 14))
            }
            VStack(alignment: .leading, spacing: 10) {
                Detail("Folder") { Text(request.directory) }
                if showsMac { Detail("Mac") { Text(request.macName) } }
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
    #if os(macOS)
    private let titleWidth: CGFloat = 76
    #else
    @ScaledMetric(relativeTo: .subheadline) private var titleWidth = 92
    #endif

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

struct SealImage: View {
    let size: CGFloat
    var body: some View {
        Image("Seal").resizable().scaledToFit().frame(width: size, height: size)
            .shadow(color: .black.opacity(0.25), radius: size / 14, y: size / 24)
            .accessibilityHidden(true)
    }
}

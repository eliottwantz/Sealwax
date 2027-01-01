import SealwaxKit
import SwiftUI

/// Shows one waiting request at a time, the same on both devices.
struct RequestBrowser: View {
    let requests: [AccessRequest]
    var showsMac = false
    /// The request being answered, and whether it was approved.
    var answering: (id: UUID, approved: Bool)?
    /// The symbol of this device's approval, or nil if it can't approve.
    let approveSymbol: String?
    let deny: (AccessRequest) -> Void
    let approve: (AccessRequest) -> Void
    @State private var selection: UUID?
    /// The request that took the place of one that ended while it was on screen.
    @State private var replacement: UUID?

    var body: some View {
        // Stays on the same request when others arrive or go.
        let index = requests.firstIndex { $0.id == selection } ?? 0
        if requests.indices.contains(index) {
            let request = requests[index]
            VStack(spacing: 0) {
                if requests.count > 1 { switcher(index) }
                if replacement == request.id {
                    Label("The last request ended. This is another one.", systemImage: "arrow.right.circle.fill")
                        .font(.subheadline.weight(.medium)).foregroundStyle(.orange)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, Metrics.margin).padding(.bottom, 10)
                }
                RequestPage(
                    request: request, showsMac: showsMac,
                    answering: answering?.id == request.id ? answering?.approved : nil, approveSymbol: approveSymbol,
                    deny: { deny(request) }, approve: { approve(request) }
                )
                .id(request.id)
            }
            .onAppear { selection = request.id }
            .onChange(of: request.id) { old, new in
                selection = new
                replacement = requests.contains { $0.id == old } ? nil : new
            }
        }
    }

    private func switcher(_ index: Int) -> some View {
        HStack {
            Button("Previous Request", systemImage: "chevron.left") { selection = requests[index - 1].id }
                .disabled(index == 0)
            Spacer()
            Text("Request \(index + 1) of \(requests.count)").monospacedDigit()
            Spacer()
            Button("Next Request", systemImage: "chevron.right") { selection = requests[index + 1].id }
                .disabled(index == requests.count - 1)
        }
        .labelStyle(.iconOnly)
        .buttonStyle(.bordered).buttonBorderShape(.circle).tint(.primary)
        #if os(iOS)
        .controlSize(.large)
        #endif
        .font(.subheadline.weight(.medium))
        .padding(.horizontal, Metrics.margin).padding(.bottom, 10)
    }
}

/// The buttons never scroll away. The line count tells that a long command goes on below them.
private struct RequestPage: View {
    let request: AccessRequest
    let showsMac: Bool
    let answering: Bool?
    let approveSymbol: String?
    let deny: () -> Void
    let approve: () -> Void
    @Environment(\.dynamicTypeSize) private var typeSize
    /// False for a moment, so that a tap meant for the request before can't approve this one.
    @State private var isSettled = false
    @State private var hasMore = false

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if let signing = request.signing {
                        Block("Sign with") { Text(Visible.text(request.secrets[0].name)).font(.title3.bold()) }
                        Block(signing.files.count == 1 ? "File" : "\(signing.files.count) files") { SignedFileList(files: signing.files) }
                    } else {
                        Block("Secrets") { SecretList(secrets: request.secrets) }
                        if request.isOutside {
                            Warning(
                                title: "Outside the sealed room",
                                text: "This command can copy the secret and send it anywhere. Approve only if you trust everything it runs.")
                        } else if !request.exposed.isEmpty {
                            Warning(
                                title: "Other programs may see the secret",
                                text: "This command may pass it on where every program on the Mac can read it for a moment.")
                        }
                        Block(lineCount > 1 ? "Command, \(lineCount) lines" : "Command") { CommandText(request: request) }
                        if let room = request.room { Block("In the sealed room, it can reach only") { RoomList(room: room) } }
                    }
                    Block("Details") { DetailList(request: request, showsMac: showsMac) }
                }
                .padding(.horizontal, Metrics.margin).padding(.vertical, 8)
            }
            .scrollBounceBehavior(.basedOnSize)
            .onScrollGeometryChange(for: Bool.self) {
                $0.contentSize.height - $0.visibleRect.maxY > 24
            } action: { hasMore = $1 }
            #if os(macOS)
            .frame(maxHeight: 560)
            .fixedSize(horizontal: false, vertical: true)
            #endif
            .overlay(alignment: .bottom) {
                if hasMore {
                    Label("More below", systemImage: "chevron.down")
                        .font(.footnote.weight(.semibold)).padding(.horizontal, 12).padding(.vertical, 6)
                        .background(.regularMaterial, in: .capsule).padding(.bottom, 4)
                        .allowsHitTesting(false)
                }
            }
            buttons
        }
        .task {
            try? await Task.sleep(for: .seconds(0.8))
            isSettled = true
        }
    }

    private var lineCount: Int { request.displayCommand.split(separator: "\n", omittingEmptySubsequences: false).count }

    private var buttons: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(spacing: 10)) : AnyLayout(HStackLayout(spacing: 12))
        return layout {
            Button(action: deny) { BusyLabel(title: "Deny", busy: answering == false) }
                .buttonStyle(QuietButtonStyle())
            if approveSymbol == nil {
                Text("Approve on your iPhone").foregroundStyle(.secondary).frame(maxWidth: .infinity)
            } else {
                Button(action: approve) { BusyLabel(title: "Approve", symbol: approveSymbol, busy: answering == true) }
                    .buttonStyle(MainButtonStyle()).disabled(!isSettled)
            }
        }
        .padding(.horizontal, Metrics.margin).padding(.vertical, 14)
    }
}

enum Metrics {
    #if os(macOS)
    static let margin: CGFloat = 20
    static let corner: CGFloat = 14
    static let inset: CGFloat = 14
    #else
    static let margin: CGFloat = 16
    static let corner: CGFloat = 22
    static let inset: CGFloat = 16
    #endif
}

private struct Block<Content: View>: View {
    let title: LocalizedStringKey
    let content: Content

    init(_ title: LocalizedStringKey, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(title).font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
                .padding(.leading, Metrics.inset).accessibilityAddTraits(.isHeader)
            content.frame(maxWidth: .infinity, alignment: .leading).padding(Metrics.inset)
                .background(.fill.tertiary, in: .rect(cornerRadius: Metrics.corner))
        }
    }
}

/// Every secret, with each way it gets to the command.
private struct SecretList: View {
    let secrets: [SecretUse]

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            ForEach(items, id: \.name) { item in
                VStack(alignment: .leading, spacing: 5) {
                    Text(Visible.text(item.name)).font(.title3.bold())
                    ForEach(item.uses, id: \.self) { use in
                        Text(use.variable.map { "$" + $0 } ?? "standard input").font(.footnote.monospaced())
                            .foregroundStyle(Color("Variable")).typesettingLanguage(.noHyphens)
                    }
                }
                .accessibilityElement(children: .combine)
            }
        }
    }

    private var items: [(name: String, uses: [SecretUse])] {
        secrets.reduce(into: []) { items, secret in
            if let index = items.firstIndex(where: { $0.name == secret.name }) { items[index].uses.append(secret) } else {
                items.append((name: secret.name, uses: [secret]))
            }
        }
    }
}

private struct Warning: View {
    let title: LocalizedStringKey, text: LocalizedStringKey

    var body: some View {
        Label {
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.headline)
                Text(text).font(.subheadline)
            }
        } icon: { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange) }
        .frame(maxWidth: .infinity, alignment: .leading).padding(Metrics.inset)
        .background(.orange.opacity(0.15), in: .rect(cornerRadius: Metrics.corner))
        .accessibilityElement(children: .combine)
    }
}

/// Everything that the command gets besides macOS's own programs, all of it on screen.
private struct RoomList: View {
    let room: RoomRequest

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            ForEach(Array(room.items.enumerated()), id: \.offset) { _, item in
                line(item.isTool ? "hammer" : item.fileCount == nil ? "doc" : "folder", item.path, detail(item))
            }
            ForEach(room.sites, id: \.self) { line("globe", $0.text, "Website") }
            ForEach(room.results, id: \.self) { line("arrow.down.doc", $0, $0.hasSuffix("/") ? "Result, all files in this folder" : "Result") }
            if room.sites.isEmpty { line("network.slash", nil, "No websites") }
        }
        .typesettingLanguage(.noHyphens)
    }

    private func detail(_ item: RoomItem) -> String {
        let size = Int64(item.size).formatted(.byteCount(style: .file))
        if item.isTool { return item.name.map { "Program, used as \(Visible.text($0)), \(size)" } ?? "Program, \(size)" }
        return item.fileCount.map { "\($0) files, \(size)" } ?? size
    }

    private func line(_ symbol: String, _ name: String?, _ detail: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: symbol).foregroundStyle(.secondary).frame(width: 22).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                if let name { Text(Visible.text(name)).font(.subheadline) }
                Text(detail).font(name == nil ? .subheadline : .footnote).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

/// What Sealwax read and will sign.
private struct SignedFileList: View {
    let files: [SignedFile]

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            ForEach(Array(files.enumerated()), id: \.offset) { _, file in
                VStack(alignment: .leading, spacing: 5) {
                    Text(file.name).font(.headline)
                    Text(Int64(file.size), format: .byteCount(style: .file)).font(.subheadline).foregroundStyle(.secondary)
                    if let path = file.path {
                        Text(Visible.text(URL(filePath: path).deletingLastPathComponent().path(percentEncoded: false)))
                            .font(.subheadline).foregroundStyle(.secondary)
                    }
                    if let text = file.text { Text(Visible.text(text)).font(.footnote.monospaced()).textSelection(.enabled) }
                    Text("SHA-256  \(Text(file.fingerprint).monospaced())").font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .typesettingLanguage(.noHyphens)
    }
}

/// The exact command. Numbers mark its real lines, so a line that only wraps can't pass for a new one.
private struct CommandText: View {
    let request: AccessRequest

    var body: some View {
        let lines = request.displayCommand.split(separator: "\n", omittingEmptySubsequences: false)
        VStack(alignment: .leading, spacing: 5) {
            ForEach(Array(lines.enumerated()), id: \.offset) { index, line in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    if lines.count > 1 {
                        ZStack(alignment: .trailing) {
                            Text("\(lines.count)").hidden()
                            Text("\(index + 1)").foregroundStyle(.tertiary)
                        }
                        .accessibilityHidden(true)
                    }
                    Text(highlighted(line)).frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
        .font(.footnote.monospaced())
        .typesettingLanguage(.noHyphens)
        .textSelection(.enabled)
    }

    /// Marks the variables that hold secrets, to show where they go.
    private func highlighted(_ line: Substring) -> AttributedString {
        var text = AttributedString(line)
        let names = request.secrets.compactMap(\.variable).map(NSRegularExpression.escapedPattern).joined(separator: "|")
        let plain = String(line)
        guard !names.isEmpty, let pattern = try? NSRegularExpression(pattern: "\\$?\\b(?:\(names))\\b|\\$\\{#?(?:\(names))\\b[^}]*\\}")
        else { return text }
        for match in pattern.matches(in: plain, range: NSRange(plain.startIndex..., in: plain)) {
            if let range = Range(match.range, in: text) { text[range].foregroundColor = Color("Variable") }
        }
        return text
    }
}

extension Locale.Language {
    /// iOS breaks long words with a hyphen that isn't in the text. Text without a language has no hyphenation rules.
    static let noHyphens = Locale.Language(identifier: "zxx")
}

private struct DetailList: View {
    let request: AccessRequest
    let showsMac: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Detail("Folder") { Text(Visible.text(request.directory)) }
            if showsMac { Detail("Mac") { Text(Visible.text(request.macName)) } }
            if !request.files.isEmpty {
                Detail("Locked files") {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(request.files, id: \.path) { Text(Visible.text($0.path)) }
                        Text("Won't run if changed").foregroundStyle(.secondary)
                    }
                }
            }
            Detail("Asked") { Text("\(request.createdAt, style: .relative) ago") }
            Detail("Expires") { Text(request.expiresAt, style: .time) }
        }
        .typesettingLanguage(.noHyphens)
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

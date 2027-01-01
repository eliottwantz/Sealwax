import CryptoKit
import SealwaxKit
import SwiftUI

/// Every secret by name. None can be shown, copied or exported.
struct SecretsView: View {
    let store: VaultStore
    /// Asks for Face ID or Touch ID.
    let unlock: (_ reason: String, _ body: (EnclavePair) throws -> Void) async throws -> Void
    @State private var sheet: Sheet?
    @State private var deleting: SecretHeader?
    @State private var failure: String?

    private enum Sheet: Identifiable {
        case add, createKey, rename(SecretHeader), replace(SecretHeader)
        var id: String {
            switch self {
            case .add: "add"
            case .createKey: "key"
            case .rename(let header): "rename \(header.id)"
            case .replace(let header): "replace \(header.id)"
            }
        }
    }

    var body: some View {
        List {
            if let problem = store.problem {
                Label("Not in step with iCloud: \(problem)", systemImage: "exclamationmark.triangle.fill").font(.subheadline)
            }
            ForEach(secrets) { secret in
                SecretRow(header: secret.header) { actions(secret.header) }
                    .contextMenu { actions(secret.header) }
            }
        }
        .overlay {
            if secrets.isEmpty {
                ContentUnavailableView {
                    Label("No Secrets", systemImage: "key.horizontal")
                } description: {
                    Text("Add one here, or let Sealwax create a signing key that nobody has ever seen.")
                } actions: {
                    Button("Add Secret…") { sheet = .add }
                }
            }
        }
        .toolbar {
            Menu("Add", systemImage: "plus") {
                Button("Add Secret…", systemImage: "key.horizontal") { sheet = .add }
                Button("Create Signing Key…", systemImage: "signature") { sheet = .createKey }
            }
        }
        .sheet(item: $sheet) { sheet in
            switch sheet {
            case .add: SecretForm(title: "Add Secret", asksName: true, asksValue: true) { name, kind, value, runsOutside in
                try store.change { try $0.add(name: name, kind: kind, secret: value, runsOutside: runsOutside) }
            }
            case .createKey: SecretForm(title: "Create Signing Key", asksName: true, asksValue: false) { name, _, _, _ in
                try store.change { try $0.createSigningKey(name: name) }
            }
            case .rename(let header): SecretForm(title: "Rename", name: header.name, asksName: true, asksValue: false) { name, _, _, _ in
                try await unlock("rename \(header.name) to \(name)") { key in
                    try store.change { try $0.change(header.id, name: name, with: key) }
                }
            }
            case .replace(let header): SecretForm(title: "Replace \(header.name)", name: header.name, kind: header.kind, asksName: false, asksValue: true) { _, _, value, _ in
                try await unlock("replace the value of \(header.name)") { key in
                    try store.change { try $0.change(header.id, secret: value, with: key) }
                }
            }
            }
        }
        .confirmationDialog(
            "Delete \(deleting?.name ?? "")?", isPresented: Binding { deleting != nil } set: { if !$0 { deleting = nil } },
            titleVisibility: .visible, presenting: deleting
        ) { header in
            Button("Delete", role: .destructive) { delete(header) }
        } message: { _ in
            Text("It's deleted on both devices and in iCloud, and Sealwax can't bring it back.")
        }
        .alert("That didn't work", isPresented: Binding { failure != nil } set: { if !$0 { failure = nil } }, presenting: failure) { _ in
        } message: { Text($0) }
        .task { try? await store.sync() }
        .refreshable { try? await store.sync() }
    }

    private var secrets: [VaultSecret] { store.vault?.secrets ?? [] }

    @ViewBuilder private func actions(_ header: SecretHeader) -> some View {
        if let key = header.publicKey {
            Button("Copy Public Key", systemImage: "doc.on.doc") { Clipboard.copy(key.base64EncodedString()) }
            if let key = try? Curve25519.Signing.PublicKey(rawRepresentation: key) {
                Button("Copy Public Key for SSH", systemImage: "terminal") { Clipboard.copy(SSHSignature.publicKeyLine(key)) }
            }
        }
        if header.kind == .value {
            Toggle("Only in the Sealed Room", systemImage: "lock.square", isOn: Binding { header.runsOutside != true } set: { allowOutside(!$0, header) })
        }
        Button("Rename…", systemImage: "pencil") { sheet = .rename(header) }
        Button("Replace Value…", systemImage: "arrow.triangle.2.circlepath") { sheet = .replace(header) }
        Button("Delete…", systemImage: "trash", role: .destructive) { deleting = header }
    }

    private func allowOutside(_ allowed: Bool, _ header: SecretHeader) {
        approve(allowed ? "let commands outside the sealed room use \(header.name)" : "keep \(header.name) in the sealed room") { key in
            try store.change { try $0.change(header.id, runsOutside: allowed, with: key) }
        }
    }

    private func delete(_ header: SecretHeader) {
        approve("delete \(header.name)") { key in try store.change { try $0.delete(header.id, with: key) } }
    }

    private func approve(_ reason: String, _ body: @escaping (EnclavePair) throws -> Void) {
        Task {
            do {
                try await unlock(reason, body)
            } catch where DeviceUnlock.isCancel(error) {
            } catch { failure = error.localizedDescription }
        }
    }
}

private struct SecretRow<Actions: View>: View {
    let header: SecretHeader
    @ViewBuilder let actions: Actions

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: header.kind == .signingKey ? "signature" : "key.horizontal").foregroundStyle(.secondary).frame(width: 26)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(Visible.text(header.name)).font(.headline)
                Text("\(header.kind == .signingKey ? "Signing key" : "Secret"), changed \(header.changedAt.formatted(date: .abbreviated, time: .omitted))")
                    .font(.subheadline).foregroundStyle(.secondary)
                if header.runsOutside == true {
                    Text("\(Image(systemName: "lock.open")) Can leave the sealed room").font(.subheadline).foregroundStyle(.orange)
                }
            }
            Spacer(minLength: 0)
            Menu("Actions for \(header.name)", systemImage: "ellipsis") { actions }.labelStyle(.iconOnly)
                .menuIndicator(.hidden).fixedSize()
                #if os(macOS)
                .buttonStyle(.borderless)
                #endif
        }
        .padding(.vertical, 4)
    }
}

/// Takes a name, a value or both. A value is never shown again, only its length.
private struct SecretForm: View {
    let title: String
    @State var name = ""
    @State var kind = SecretKind.value
    let asksName: Bool
    let asksValue: Bool
    let save: (String, SecretKind, Data, _ runsOutside: Bool) async throws -> Void
    @State private var staysInRoom = true
    @State private var typed = ""
    @State private var pasted: Data?
    @State private var problem: String?
    @State private var saving = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                if asksName { TextField("Name", text: $name, prompt: Text("Example API key")).autocorrectionDisabled() }
                if asksValue {
                    if asksName {
                        Picker("Kind", selection: $kind) {
                            Text("Secret").tag(SecretKind.value)
                            Text("Signing key (Ed25519)").tag(SecretKind.signingKey)
                        }
                    }
                    Section {
                        if let pasted {
                            LabeledContent("Value") {
                                Text("\(pasted.count) bytes pasted")
                                Button("Clear") { self.pasted = nil }
                            }
                        } else {
                            SecureField("Value", text: $typed, prompt: Text("Type it, or paste below"))
                            PasteButton(payloadType: String.self) { take($0.first) }.disabled(!typed.isEmpty)
                        }
                    } footer: {
                        Text("Sealwax never shows it again. Pasting empties the clipboard.")
                    }
                    if asksName, kind == .value {
                        Section {
                            Toggle("Only in the sealed room", isOn: $staysInRoom)
                        } footer: {
                            Text("A command there reaches only what you approve. Outside, it could copy the secret.")
                        }
                    }
                }
                if let problem {
                    Label(problem, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
            }
            .formStyle(.grouped)
            .navigationTitle(title)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { Task { await close() } } }
                ToolbarItem(placement: .confirmationAction) { Button("Save", action: submit).disabled(!isComplete || saving) }
            }
        }
        #if os(macOS)
        .frame(width: 420, height: asksValue ? (asksName ? 430 : 330) : 170)
        #endif
        .interactiveDismissDisabled(saving || !typed.isEmpty)
    }

    private var value: Data { pasted ?? Data(typed.utf8) }
    private var isComplete: Bool { !name.isEmpty && (!asksValue || !value.isEmpty) }

    private func take(_ text: String?) {
        guard let text, !text.isEmpty else { return }
        pasted = Data(text.utf8)
        typed = ""
        Clipboard.clear()
    }

    /// Empties the field first. iOS takes it for a password, and would offer to save what it holds in Passwords,
    /// where it can be read.
    private func close() async {
        typed = ""
        try? await Task.sleep(for: .milliseconds(50))
        dismiss()
    }

    private func submit() {
        saving = true
        Task {
            defer { saving = false }
            do {
                try await save(name, kind, value, kind == .value && !staysInRoom)
                await close()
            } catch where DeviceUnlock.isCancel(error) {
            } catch { problem = error.localizedDescription }
        }
    }
}

enum Clipboard {
    static func copy(_ text: String) {
        #if os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #else
        UIPasteboard.general.string = text
        #endif
    }

    #if os(macOS)
    /// For the recovery key: stays on this Mac, asks clipboard histories to skip it, and is gone after two minutes.
    static func copyBriefly(_ text: String) {
        let pasteboard = NSPasteboard.general
        pasteboard.prepareForNewContents(with: .currentHostOnly)
        pasteboard.setString(text, forType: .string)
        pasteboard.setString("", forType: .init("org.nspasteboard.ConcealedType"))
        let change = pasteboard.changeCount
        Task {
            try? await Task.sleep(for: .seconds(120))
            if pasteboard.changeCount == change { clear() }
        }
    }
    #endif

    static func clear() {
        #if os(macOS)
        NSPasteboard.general.clearContents()
        #else
        UIPasteboard.general.items = []
        #endif
    }
}

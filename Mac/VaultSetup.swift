import SealwaxKit
import SwiftUI

/// Creates the vault, or brings back the one from the iPhone or iCloud.
struct VaultSetup: View {
    let broker: Broker
    let problem: String?
    @State private var step = Step.start
    @State private var typed = ""
    @State private var replacing = false
    @State private var failure: String?
    @State private var busy = false
    @State private var copied = false

    private enum Step {
        case start, existing, enter
        case show(RecoveryKey)
        /// Two groups to type back, which proves that it was saved.
        case check(RecoveryKey, [Int])
    }

    var body: some View {
        Group {
            switch step {
            case .start:
                SetupPage(
                    title: "Create your vault",
                    text: "Your secrets are kept on this Mac, on your iPhone and encrypted in iCloud. Each use needs Touch ID or Face ID.",
                    problem: failure ?? problem
                ) {
                    VStack(spacing: 14) {
                        Button { Task { await begin() } } label: { BusyLabel(title: "Create Vault", busy: busy) }
                            .buttonStyle(MainButtonStyle()).disabled(busy).frame(width: 240)
                        Button("I already have one") { step = .existing }.buttonStyle(.link)
                    }
                }
            case .existing:
                SetupPage(
                    title: "Bring back your vault", text: "Your iPhone can give it to this Mac. If you lost both devices, use your recovery key.",
                    problem: failure ?? problem
                ) {
                    VStack(spacing: 12) {
                        Button("Use My iPhone") { Task { await broker.pair() } }.buttonStyle(MainButtonStyle())
                        Button("Use the Recovery Key") { step = .enter }.buttonStyle(QuietButtonStyle())
                        Button("Back") { step = .start }.buttonStyle(.link)
                    }
                    .frame(width: 260)
                }
            case .enter:
                SetupPage(title: "Enter your recovery key", text: "All 14 groups. Spaces and capital letters don't matter.", problem: failure) {
                    VStack(spacing: 14) {
                        TextField("Recovery key", text: $typed, axis: .vertical).lineLimit(3...14).font(.body.monospaced())
                            .textFieldStyle(.roundedBorder).autocorrectionDisabled().modifier(HiddenFromPrograms())
                        Button { Task { await recover() } } label: { BusyLabel(title: "Recover", busy: busy) }
                            .buttonStyle(MainButtonStyle()).disabled(typed.isEmpty || busy)
                        Button("Back") { (step, failure, typed) = (.existing, nil, "") }.buttonStyle(.link)
                    }
                }
            case .show(let key):
                SetupPage(
                    title: "Your recovery key",
                    text: "Save it in a password manager or write it on paper. It opens everything without Face ID, and it's shown only now.",
                    problem: nil
                ) {
                    VStack(spacing: 20) {
                        RecoveryGrid(groups: key.groups).modifier(HiddenFromPrograms())
                        VStack(spacing: 10) {
                            HStack(spacing: 12) {
                                Button(copied ? "Copied" : "Copy") {
                                    Clipboard.copyBriefly(key.numberedText)
                                    copied = true
                                }
                                .buttonStyle(QuietButtonStyle())
                                Button("I Saved It") { step = .check(key, Array((0..<14).shuffled().prefix(2)).sorted()) }
                                    .buttonStyle(MainButtonStyle())
                            }
                            Text("A copy leaves the clipboard after two minutes.").font(.callout).foregroundStyle(.secondary)
                        }
                    }
                }
            case .check(let key, let places):
                SetupPage(
                    title: "Check your copy", text: "Type groups \(places[0] + 1) and \(places[1] + 1).", problem: failure
                ) {
                    VStack(spacing: 14) {
                        TextField("Two groups", text: $typed).font(.title2.monospaced()).multilineTextAlignment(.center)
                            .textFieldStyle(.roundedBorder).autocorrectionDisabled()
                        Button { Task { await create(key, places) } } label: { BusyLabel(title: "Create Vault", busy: busy) }
                            .buttonStyle(MainButtonStyle()).disabled(busy || typed.isEmpty)
                        Button("Show the Key Again") { (step, failure, typed) = (.show(key), nil, "") }.buttonStyle(.link)
                    }
                }
            }
        }
        .confirmationDialog("Replace the vault in iCloud?", isPresented: $replacing) {
            Button("Replace It", role: .destructive) { show() }
        } message: {
            Text("iCloud already has a vault. Its secrets will be lost unless another device still has them. To keep them, choose “I already have one”.")
        }
    }

    private func attempt(_ body: () async throws -> Void) async {
        busy = true
        defer { busy = false }
        failure = nil
        do { try await body() } catch { failure = error.localizedDescription }
    }

    private func show() { (step, copied) = (.show(RecoveryKey()), false) }

    private func begin() async {
        await attempt { if try await broker.store.hasCloudVault() { replacing = true } else { show() } }
    }

    private func create(_ key: RecoveryKey, _ places: [Int]) async {
        let entered = typed.uppercased().filter { !$0.isWhitespace && $0 != "-" }
        guard entered == places.map({ key.groups[$0] }).joined() else {
            failure = "That isn't what the key says. Check your copy."
            return
        }
        await attempt { try await broker.createVault(key) }
    }

    private func recover() async {
        await attempt { try await broker.recoverVault(RecoveryKey(text: typed)) }
    }
}

/// Any program with the right permission, such as an agent that uses the Mac, could read the key from a screenshot or
/// from what macOS tells assistive apps. VoiceOver still gets it.
private struct HiddenFromPrograms: ViewModifier {
    @Environment(\.accessibilityVoiceOverEnabled) private var hasVoiceOver

    func body(content: Content) -> some View {
        content.accessibilityHidden(!hasVoiceOver).background(HiddenFromCapture())
    }
}

/// Keeps the window out of screenshots and screen sharing while it's there.
private struct HiddenFromCapture: NSViewRepresentable {
    final class Marker: NSView {
        private weak var covered: NSWindow?
        override func viewDidMoveToWindow() {
            covered?.sharingType = .readOnly
            covered = window
            window?.sharingType = .none
        }
    }
    func makeNSView(context: Context) -> Marker { Marker() }
    func updateNSView(_ view: Marker, context: Context) {}
}

private struct RecoveryGrid: View {
    let groups: [String]

    var body: some View {
        LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 3), spacing: 10) {
            ForEach(Array(groups.enumerated()), id: \.offset) { index, group in
                HStack(spacing: 8) {
                    Text("\(index + 1)").font(.caption.monospacedDigit()).foregroundStyle(.secondary).frame(width: 18, alignment: .trailing)
                    Text(group).font(.title3.monospaced().weight(.semibold))
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityElement(children: .combine)
            }
        }
        .padding(18)
        .background(.fill.tertiary, in: .rect(cornerRadius: 14))
    }
}

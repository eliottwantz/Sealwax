import SealwaxKit
import SwiftUI

/// Walks through the setup once, and is a settings window from then on.
struct MainView: View {
    let broker: Broker
    @Bindable var updates: Updates
    @State private var installation = Installation()
    @State private var removingPhone = false
    @State private var renewing = false
    @State private var turningOffRoom = false
    @State private var skipsPhone = false
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Group {
            if let offer = broker.offer, let code = QRCode.image(offer) {
                SetupPage(title: "Pair your iPhone", text: "Open Sealwax on your iPhone and scan this code.", problem: problem) {
                    VStack(spacing: 18) {
                        Image(nsImage: code).interpolation(.none).resizable().frame(width: 240, height: 240)
                            .padding(14).background(.white, in: .rect(cornerRadius: 20))
                            .accessibilityLabel("Pairing code")
                        Button("Cancel") { broker.cancelPairing() }.buttonStyle(.link)
                    }
                }
            } else if let candidate = broker.candidate {
                SetupPage(
                    title: "Is this your iPhone?", text: broker.candidateHasOtherVault
                        ? "Your iPhone must show the same number. It also has another vault, which this Mac's will replace."
                        : "Your iPhone must show the same number.", problem: problem
                ) {
                    VStack(spacing: 18) {
                        Text(candidate.code).font(.system(size: 44, weight: .semibold).monospacedDigit())
                            .textSelection(.enabled)
                        HStack(spacing: 12) {
                            Button("Different Number") { Task { await broker.confirmPhone(false) } }.buttonStyle(QuietButtonStyle())
                            Button("Same Number") { Task { await broker.confirmPhone(true) } }.buttonStyle(MainButtonStyle())
                        }
                    }
                }
            } else if broker.joining {
                SetupPage(title: "Getting your vault", text: "Keep Sealwax open on your iPhone, and approve there with Face ID.", problem: problem) {
                    VStack(spacing: 18) {
                        ProgressView()
                        Button("Cancel") { broker.cancelPairing() }.buttonStyle(.link)
                    }
                }
            } else if broker.vault == nil {
                VaultSetup(broker: broker, problem: problem)
            } else if broker.phone != nil || skipsPhone {
                settings
            } else {
                SetupPage(
                    title: "Pair your iPhone", text: "Commands can use your secrets only after you approve them, here or on your iPhone.",
                    problem: problem
                ) {
                    VStack(spacing: 14) {
                        Button("Show Pairing Code") { Task { await broker.pair() } }.buttonStyle(MainButtonStyle()).frame(width: 240)
                        if broker.hasTouchID { Button("Not Now") { skipsPhone = true }.buttonStyle(.link) }
                    }
                }
            }
        }
        .controlSize(.large)
        .frame(width: 440)
        .confirmationDialog("Remove this iPhone?", isPresented: $removingPhone) {
            Button("Remove iPhone", role: .destructive) { broker.removePhone() }
        } message: {
            Text("It can no longer approve anything or see changes to your vault, and waiting requests are denied. Touch ID on this Mac keeps working.")
        }
        .confirmationDialog("Turn off the sealed room?", isPresented: $turningOffRoom) {
            Button("Turn Off", role: .destructive) { Task { await broker.room.turnOff() } }
        } message: {
            Text("Commands can't use your secrets until you turn it on again, except those that you let leave the room.")
        }
        // The user allows it in System Settings.
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in broker.room.look() }
        .confirmationDialog("Make a new Touch ID key?", isPresented: $renewing) {
            Button("Make New Key") { Task { await broker.renewTouchID() } }
        } message: {
            Text("macOS drops the key when a fingerprint is added or removed. Until you allow the new one on your iPhone, this Mac can't open any secret.")
        }
    }

    private var problem: String? { broker.problem ?? installation.problem ?? broker.room.problem }

    private var settings: some View {
        VStack(spacing: 0) {
            HStack(spacing: 14) {
                SealImage(size: 56)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Sealwax is ready").font(.title2.bold())
                    Text(approvers).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 24).padding(.top, 20)
            Form {
                if let problem { Section { ProblemNote(text: problem) } }
                if broker.phoneNeedsUnlock { Section { PhoneUnlockNote(broker: broker) } }
                Section {
                    if let phone = broker.phone {
                        LabeledContent {
                            Button("Remove…") { removingPhone = true }
                        } label: {
                            Text("iPhone")
                            Text(phone.name)
                        }
                    } else {
                        LabeledContent {
                            Button("Pair…") { Task { await broker.pair() } }
                        } label: {
                            Text("iPhone")
                            Text("Not paired")
                        }
                    }
                    LabeledContent {
                        Button("Show") { openWindow(id: "secrets") }
                    } label: {
                        Text("Secrets")
                        Text("\(broker.vault?.secrets.count ?? 0) in your vault")
                    }
                    LabeledContent {
                        switch broker.room.state {
                        case .on: Button("Turn Off…") { turningOffRoom = true }
                        case .needsApproval, .off: Button("Turn On…") { broker.room.turnOn() }
                        }
                    } label: {
                        Text("Sealed room")
                        switch broker.room.state {
                        case .on: Text("Commands reach only what you approve.")
                        case .needsApproval: Text("Allow Sealwax in System Settings, under Login Items.").foregroundStyle(.orange)
                        case .off: Text("Commands need it, unless you allow more for a secret.").foregroundStyle(.orange)
                        }
                    }
                    if broker.hasTouchID, broker.phone != nil {
                        LabeledContent {
                            Button("New Key…") { renewing = true }
                        } label: {
                            Text("Touch ID")
                            Text("Only needed after a fingerprint was added.")
                        }
                    }
                }
                Section {
                    Toggle(
                        "Start at login",
                        isOn: Binding { installation.startsAtLogin } set: { installation.setStartsAtLogin($0) })
                    LabeledContent {
                        if installation.hasCommand {
                            Text("Installed")
                        } else {
                            Button("Install") { installation.installCommand() }
                        }
                    } label: {
                        Text("Terminal command")
                        Text("sealwax").monospaced()
                    }
                    LabeledContent("History") { Button("Show") { openWindow(id: "history") } }
                }
                Section {
                    LabeledContent {
                        Button(updates.available.map { "Update to \($0)…" } ?? "Check for Updates…") { updates.check() }
                            .disabled(!updates.canCheck)
                    } label: {
                        Text("Version")
                        Text(Updates.version)
                    }
                    Toggle(isOn: $updates.installsAutomatically) {
                        Text("Install updates automatically")
                        Text("Sealwax restarts when no request or command is active.")
                    }
                }
            }
            .formStyle(.grouped)
            .scrollDisabled(true)
            .controlSize(.regular)
            .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var approvers: String {
        switch (broker.phone != nil && !broker.phoneNeedsUnlock, broker.hasTouchID) {
        case (true, true): "Approve with Touch ID or on your iPhone"
        case (true, false): "Approve on your iPhone"
        default: "Approve with Touch ID"
        }
    }
}

struct PhoneUnlockNote: View {
    let broker: Broker

    var body: some View {
        LabeledContent {
            Button("Allow…") { Task { await broker.unlockForPhone() } }
        } label: {
            Label("Your iPhone can't approve everything yet", systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
            Text("Allow it once with Touch ID.")
        }
    }
}

struct SetupPage<Content: View>: View {
    let title: LocalizedStringKey
    let text: LocalizedStringKey
    let problem: String?
    @ViewBuilder let content: Content

    var body: some View {
        VStack(spacing: 22) {
            SealImage(size: 88)
            VStack(spacing: 8) {
                Text(title).font(.title.bold())
                Text(text).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            content
            if let problem { ProblemNote(text: problem) }
        }
        .multilineTextAlignment(.center)
        .padding(.horizontal, 40).padding(.top, 16).padding(.bottom, 36)
        .frame(maxWidth: .infinity)
    }
}

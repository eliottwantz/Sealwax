import SealwaxKit
import SwiftUI

/// Walks through the setup once, and is a settings window from then on.
struct MainView: View {
    let broker: Broker
    @Bindable var updates: Updates
    @State private var token = ""
    @State private var installation = Installation()
    @State private var removingPhone = false
    @State private var disconnecting = false
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Group {
            if let offer = broker.offer, let code = QRCode.image(offer) {
                SetupPage(title: "Pair your iPhone", text: "Open Sealwax on your iPhone and scan this code.", problem: problem) {
                    Image(nsImage: code).interpolation(.none).resizable().frame(width: 240, height: 240)
                        .padding(14).background(.white, in: .rect(cornerRadius: 20))
                        .accessibilityLabel("Pairing code")
                }
            } else if let candidate = broker.candidate {
                SetupPage(
                    title: "Is this your iPhone?", text: "Your iPhone must show the same number.", problem: problem
                ) {
                    VStack(spacing: 18) {
                        Text(candidate.code).font(.system(size: 44, weight: .semibold).monospacedDigit())
                            .textSelection(.enabled)
                        Text(Visible.text(candidate.phone.name)).foregroundStyle(.secondary)
                        HStack(spacing: 12) {
                            Button("Different Number") { broker.confirmPhone(false) }.buttonStyle(QuietButtonStyle())
                            Button("Same Number") { broker.confirmPhone(true) }.buttonStyle(MainButtonStyle())
                        }
                    }
                }
            } else if broker.access != nil {
                settings
            } else if broker.phone != nil {
                connect
            } else {
                SetupPage(
                    title: "Pair your iPhone", text: "Commands can use your secrets only after you approve them, here or on your iPhone.",
                    problem: problem
                ) {
                    Button("Show Pairing Code") { Task { await broker.pair() } }.buttonStyle(MainButtonStyle()).frame(width: 240)
                }
            }
        }
        .controlSize(.large)
        .frame(width: 440)
        .confirmationDialog("Remove this iPhone?", isPresented: $removingPhone) {
            Button("Remove iPhone", role: .destructive) { broker.removePhone() }
        } message: {
            Text("It can no longer approve anything, and waiting requests are denied. Touch ID on this Mac keeps working.")
        }
        .confirmationDialog("Delete the 1Password token?", isPresented: $disconnecting) {
            Button("Delete Token", role: .destructive) { broker.disconnect() }
        } message: {
            Text("Sealwax can't use any secret until you connect again, and waiting requests are denied. The token itself stays valid until you delete the service account in 1Password.")
        }
    }

    private var problem: String? { broker.problem ?? installation.problem }

    private var connect: some View {
        SetupPage(
            title: "Connect 1Password",
            text: "Paste the token of a service account that can only read the Sealwax vault. It's locked with Face ID and Touch ID, and can't be shown again.",
            problem: problem
        ) {
            VStack(spacing: 14) {
                SecureField("Service account token", text: $token).textFieldStyle(.roundedBorder)
                Button("Connect 1Password") {
                    broker.connect(token: token)
                    token = ""
                }
                .buttonStyle(MainButtonStyle()).disabled(token.isEmpty)
                Button("Remove iPhone…") { removingPhone = true }.buttonStyle(.link)
            }
        }
    }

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
                            Text("Not paired. After pairing, connect 1Password again.")
                        }
                    }
                    LabeledContent {
                        Button("Delete Token…") { disconnecting = true }
                    } label: {
                        Text("1Password")
                        Text(
                            broker.access?.opensWithTouchID == true
                                ? "Connected" : "Connected without Touch ID. To add it, delete the token and connect again.")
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
        switch (broker.phone != nil, broker.access?.opensWithTouchID == true) {
        case (true, true): "Approve with Touch ID or on your iPhone"
        case (true, false): "Approve on your iPhone"
        default: "Approve with Touch ID"
        }
    }
}

private struct SetupPage<Content: View>: View {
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

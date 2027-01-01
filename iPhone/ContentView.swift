import SealwaxKit
import SwiftUI

struct ContentView: View {
    @Bindable var approver: Approver
    @State private var scanning = false
    @State private var showsSecrets = false
    @State private var renewing = false

    var body: some View {
        NavigationStack {
            content
                .background(Color(.systemGroupedBackground))
                .toolbar {
                    if approver.macKey != nil {
                        Menu("More", systemImage: "ellipsis") {
                            Button("Secrets", systemImage: "key.horizontal") { showsSecrets = true }
                            Button("Pair Again", systemImage: "qrcode.viewfinder") { scanning = true }
                            Button("New Face ID Key", systemImage: "faceid") { renewing = true }
                        }
                    }
                }
        }
        .disabled(approver.busy)
        .overlay { AnswerStamp(answer: approver.lastAnswer) }
        .alert("That didn't work", isPresented: $approver.failure.isPresent, presenting: approver.failure) { _ in
        } message: { Text($0) }
        .confirmationDialog("Make a new Face ID key?", isPresented: $renewing, titleVisibility: .visible) {
            Button("Make New Key") { Task { await approver.renewFaceID() } }
        } message: {
            Text("Only needed after Face ID was changed. Until you allow the new key on your Mac, this iPhone can't approve anything.")
        }
        .sheet(isPresented: $showsSecrets) {
            NavigationStack {
                SecretsView(store: approver.store, unlock: approver.unlock)
                    .navigationTitle("Secrets")
                    .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Done") { showsSecrets = false } } }
            }
        }
        .fullScreenCover(isPresented: Binding { approver.pairingCode != nil } set: { _ in }) {
            PairingCheck(code: approver.pairingCode ?? "", cancel: approver.cancelPairing)
        }
        #if DEBUG
        .onAppear { if Demo.current == .secrets { showsSecrets = true } }
        #endif
        .fullScreenCover(isPresented: $scanning) {
            ScannerScreen { text in
                scanning = false
                Task { await approver.pair(with: text) }
            }
        }
    }

    @ViewBuilder private var content: some View {
        if approver.macKey == nil {
            Welcome(pairing: approver.busy) { scanning = true }
        } else {
            Group {
                if approver.requests.isEmpty {
                    // Scrolls only so that it can be pulled to refresh.
                    ScrollView { emptyState.containerRelativeFrame(.vertical) }
                        .safeAreaInset(edge: .top) { macNote }
                } else {
                    VStack(spacing: 0) {
                        if let problem = approver.problem {
                            ProblemNote(text: problem).padding(.horizontal, 16).padding(.bottom, 10)
                        }
                        macNote
                        RequestBrowser(
                            requests: approver.requests.map(\.request), showsMac: true,
                            answering: approver.answering.map { ($0.id, $0.approved) }, approveSymbol: "faceid",
                            deny: { answer($0, approver.deny) }, approve: { answer($0, approver.approve) })
                    }
                }
            }
            .refreshable { await approver.refresh() }
            .navigationTitle("Sealwax")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar(removing: .title)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    HStack(spacing: 10) {
                        SealImage(size: 40)
                        Text("Sealwax").font(.largeTitle.bold())
                    }
                    .fixedSize()
                    .accessibilityElement(children: .combine)
                    .accessibilityAddTraits(.isHeader)
                }
                .sharedBackgroundVisibility(.hidden)
            }
        }
    }

    /// After the Mac was replaced, or its fingerprints changed.
    @ViewBuilder private var macNote: some View {
        if approver.store.vault?.canUnlockMore(with: .phone) == true {
            HStack {
                Text("Your Mac can't open every secret.").font(.subheadline)
                Spacer()
                Button("Allow…") { Task { await approver.unlockForMac() } }.font(.subheadline.bold())
            }
            .padding(16)
            .background(Color(.secondarySystemGroupedBackground), in: .rect(cornerRadius: 20))
            .padding(.horizontal, 16).padding(.bottom, 10)
        }
    }

    private func answer(_ request: AccessRequest, _ send: @escaping (IncomingRequest) async -> Void) {
        guard let incoming = approver.requests.first(where: { $0.id == request.id }) else { return }
        Task { await send(incoming) }
    }

    @ViewBuilder private var emptyState: some View {
        if approver.hasLoaded || approver.problem != nil {
            VStack(spacing: 20) {
                SealImage(size: 120)
                VStack(spacing: 6) {
                    Text(approver.problem == nil ? "Nothing to approve" : "Can't check for requests").font(.title2.bold())
                    Text(approver.problem ?? "When a command on your Mac needs a secret, you'll be asked here.")
                        .foregroundStyle(.secondary)
                }
            }
            .multilineTextAlignment(.center)
            .padding(.horizontal, 40)
            .accessibilityElement(children: .combine)
        } else {
            ProgressView("Checking for requests")
        }
    }
}

/// Stays until the Mac has confirmed the number.
private struct PairingCheck: View {
    let code: String
    let cancel: () -> Void

    var body: some View {
        VStack(spacing: 24) {
            Spacer()
            SealImage(size: 110)
            Text(code).font(.system(size: 54, weight: .semibold).monospacedDigit())
            VStack(spacing: 8) {
                Text("Check your Mac").font(.title2.bold())
                Text("If it shows the same number, choose Same Number there. If it doesn't, choose Different Number, and cancel here.")
                    .foregroundStyle(.secondary)
            }
            ProgressView().padding(.top, 8)
            Spacer()
            Button("Cancel", action: cancel).buttonStyle(QuietButtonStyle())
        }
        .multilineTextAlignment(.center)
        .padding(.horizontal, 28).padding(.bottom, 16)
    }
}

/// Shown until this iPhone is paired.
private struct Welcome: View {
    let pairing: Bool
    let scan: () -> Void

    var body: some View {
        ScrollView {
            VStack(spacing: 28) {
                SealImage(size: 170)
                VStack(spacing: 10) {
                    Text("Pair your Mac").font(.largeTitle.bold())
                    Text("Commands on your Mac can use your secrets only after you approve them, here or on the Mac.")
                        .foregroundStyle(.secondary)
                }
                Text("Open Sealwax on your Mac, then scan the code it shows.")
            }
            .multilineTextAlignment(.center)
            .padding(.horizontal, 32)
            .padding(.vertical, 40)
            .frame(maxWidth: .infinity)
        }
        .defaultScrollAnchor(.center, for: .alignment)
        .scrollBounceBehavior(.basedOnSize)
        .safeAreaBar(edge: .bottom) {
            Button(action: scan) {
                BusyLabel(title: pairing ? "Pairing" : "Scan Code", symbol: "qrcode.viewfinder", busy: pairing)
            }
            .buttonStyle(MainButtonStyle())
            .padding(.horizontal, 24)
            .padding(.bottom, 12)
        }
    }
}

private struct ProblemNote: View {
    let text: String

    var body: some View {
        Label {
            Text(text).frame(maxWidth: .infinity, alignment: .leading)
        } icon: {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
        }
        .font(.subheadline)
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground), in: .rect(cornerRadius: 20))
    }
}

/// Presses the seal onto the screen after an approval. It never blocks the next tap.
private struct AnswerStamp: View {
    let answer: Approver.Answering?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack {
            if let answer {
                VStack(spacing: 14) {
                    if answer.approved {
                        SealImage(size: 110)
                    } else {
                        Image(systemName: "xmark").font(.system(size: 56, weight: .semibold))
                            .foregroundStyle(.secondary).frame(height: 110)
                    }
                    Text(answer.approved ? "Approved" : "Denied").font(.title3.bold())
                }
                .frame(width: 190, height: 190)
                .background(.regularMaterial, in: .rect(cornerRadius: 36))
                .transition(
                    reduceMotion ? .opacity : .asymmetric(insertion: .scale(scale: 1.5).combined(with: .opacity), removal: .opacity))
                .id(answer.id)
            }
        }
        .animation(.spring(duration: 0.35, bounce: 0.25), value: answer)
        .allowsHitTesting(false)
        .sensoryFeedback(trigger: answer) { _, new in new.map { $0.approved ? .success : .impact } }
        .onChange(of: answer) { _, new in
            if let new { AccessibilityNotification.Announcement(new.approved ? "Approved" : "Denied").post() }
        }
    }
}

extension Optional {
    /// For alerts: closing one clears the value behind it.
    var isPresent: Bool {
        get { self != nil }
        set { if !newValue { self = nil } }
    }
}

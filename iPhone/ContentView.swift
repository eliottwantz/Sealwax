import SealwaxKit
import SwiftUI

struct ContentView: View {
    @Bindable var approver: Approver
    @State private var scanning = false

    var body: some View {
        NavigationStack {
            content
                .background(Color(.systemGroupedBackground))
                .toolbar {
                    if approver.macKey != nil {
                        Menu("More", systemImage: "ellipsis") {
                            Button("Pair Again", systemImage: "qrcode.viewfinder") { scanning = true }
                        }
                    }
                }
        }
        .disabled(approver.busy)
        .overlay { AnswerStamp(answer: approver.lastAnswer) }
        .alert("That didn't work", isPresented: $approver.failure.isPresent, presenting: approver.failure) { _ in
        } message: { Text($0) }
        .alert(
            approver.pairingCode ?? "", isPresented: $approver.pairingCode.isPresent
        ) { Button("Done") {} } message: {
            Text("Your Mac must show the same number. If it doesn't, choose Different Number there.")
        }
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
                } else {
                    VStack(spacing: 0) {
                        if let problem = approver.problem {
                            ProblemNote(text: problem).padding(.horizontal, 16).padding(.bottom, 10)
                        }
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

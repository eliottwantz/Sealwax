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
            ScrollView {
                LazyVStack(spacing: 16) {
                    if let problem = approver.problem, !approver.requests.isEmpty { ProblemNote(text: problem) }
                    ForEach(approver.requests) { RequestCard(incoming: $0, approver: approver) }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .animation(.smooth, value: approver.requests.map(\.id))
            }
            .overlay { if approver.requests.isEmpty { emptyState } }
            .refreshable { await approver.refresh() }
            .navigationTitle("Sealwax")
            .navigationSubtitle(approver.requests.count < 2 ? "" : "\(approver.requests.count) waiting for you")
        }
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

struct SealImage: View {
    let size: CGFloat
    var body: some View {
        Image(.seal).resizable().scaledToFit().frame(width: size, height: size)
            .shadow(color: .black.opacity(0.25), radius: size / 14, y: size / 24)
            .accessibilityHidden(true)
    }
}

/// Black on light, white on dark. Red would read as "stop", and belongs to the seal.
struct MainButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.headline).foregroundStyle(Color(.systemBackground))
            .frame(maxWidth: .infinity, minHeight: 52).padding(.horizontal, 12)
            .background(Color.primary, in: .capsule)
            .opacity(configuration.isPressed ? 0.7 : 1)
    }
}

struct QuietButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.headline).foregroundStyle(Color.primary)
            .frame(maxWidth: .infinity, minHeight: 52).padding(.horizontal, 12)
            .background(Color(.tertiarySystemFill), in: .capsule)
            .opacity(configuration.isPressed ? 0.6 : 1)
    }
}

/// Swaps the symbol for a spinner while the button's work runs.
struct BusyLabel: View {
    let title: LocalizedStringKey
    var symbol: String?
    let busy: Bool

    var body: some View {
        HStack(spacing: 8) {
            if busy {
                ProgressView().tint(symbol == nil ? Color.primary : Color(.systemBackground))
            } else if let symbol {
                Image(systemName: symbol).accessibilityHidden(true)
            }
            Text(title)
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

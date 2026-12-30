import CoreImage.CIFilterBuiltins
import SealwaxKit
import SwiftUI

@main
struct SealwaxApp: App {
    @State private var broker: Broker
    private let panel: RequestPanel

    init() {
        if CommandLine.arguments.contains("--check-notifications") { Self.checkNotifications() }
        Installation.quitIfAlreadyRunning()
        let broker = Broker()
        _broker = State(initialValue: broker)
        panel = RequestPanel(broker: broker)
    }

    /// Prints this account's iCloud subscriptions and quits, without disturbing a running copy.
    private static func checkNotifications() -> Never {
        Task.detached {
            do { print(try await Mailbox().describeSubscriptions().joined(separator: "\n")) } catch { print(error) }
            exit(0)
        }
        dispatchMain()
    }

    var body: some Scene {
        Window("Sealwax", id: "main") { MainView(broker: broker) }
            .windowResizability(.contentSize)
            // At login, show the window only if something is left to set up.
            .defaultLaunchBehavior(broker.access == nil ? .presented : .suppressed)
            .restorationBehavior(.disabled)
        Window("Sealwax History", id: "history") { HistoryView(history: broker.history) }
            .defaultSize(width: 640, height: 480)
            .defaultLaunchBehavior(.suppressed)
            .restorationBehavior(.disabled)
        MenuBarExtra("Sealwax", systemImage: broker.waiting.isEmpty ? "seal" : "seal.fill") {
            MenuContent(broker: broker)
        }
    }
}

struct MenuContent: View {
    let broker: Broker
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        ForEach(broker.waiting) { Text("Waiting: \($0.summary)") }
        Button("Open Sealwax") {
            openWindow(id: "main")
            NSApp.activate()
        }
        Button("History") {
            openWindow(id: "history")
            NSApp.activate()
        }
        Button("Quit Sealwax") { NSApp.terminate(nil) }
    }
}

struct MainView: View {
    let broker: Broker
    @State private var token = ""
    @State private var installation = Installation()
    @State private var removingPhone = false
    @State private var disconnecting = false
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(spacing: 16) {
            if let offer = broker.offer, let code = QRCode.image(offer) {
                Text("Pair your iPhone").font(.title2.bold())
                Text("Open Sealwax on your iPhone and scan this code.").foregroundStyle(.secondary)
                Image(nsImage: code).interpolation(.none).resizable().frame(width: 260, height: 260)
            } else {
                phoneSection
                Divider()
                accessSection
                if broker.access != nil {
                    Divider()
                    installationSection
                }
            }
            if let problem = broker.problem ?? installation.problem {
                Text(problem).foregroundStyle(.red).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .multilineTextAlignment(.center)
        .padding(28)
        .frame(width: 400)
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

    @ViewBuilder private var phoneSection: some View {
        if let phone = broker.phone {
            Text("Paired with \(phone.name)").font(.title2.bold())
            Button("Remove iPhone…") { removingPhone = true }
        } else {
            Text("No iPhone is paired").font(.title2.bold())
            if broker.access != nil {
                Text("Touch ID still approves. After pairing, connect 1Password again so that the iPhone can too.")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Button("Pair iPhone") { Task { await broker.pair() } }.buttonStyle(.borderedProminent)
        }
    }

    @ViewBuilder private var accessSection: some View {
        if broker.access != nil {
            Label("1Password is connected", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
            if broker.access?.opensWithTouchID != true {
                Text("To approve with Touch ID too, delete the token and connect again.").foregroundStyle(.secondary)
            }
            Button("Delete Token…") { disconnecting = true }
        } else if broker.phone != nil {
            Text("Paste the token of a 1Password service account that can only read the Sealwax vault. Sealwax locks it with your iPhone's Face ID and this Mac's Touch ID, and can't show it again.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            SecureField("Service account token", text: $token)
            Button("Connect 1Password") {
                broker.connect(token: token)
                token = ""
            }
            .buttonStyle(.borderedProminent).disabled(token.isEmpty)
        } else {
            Text("Pair your iPhone, then connect 1Password.").foregroundStyle(.secondary)
        }
    }

    @ViewBuilder private var installationSection: some View {
        Toggle(
            "Start at login",
            isOn: Binding { installation.startsAtLogin } set: { installation.setStartsAtLogin($0) })
        if installation.hasCommand {
            Text("The sealwax command is installed.").foregroundStyle(.secondary)
        } else {
            Button("Install the sealwax Command") { installation.installCommand() }
        }
        Button("Show History") { openWindow(id: "history") }
    }
}

enum QRCode {
    static func image(_ offer: PairingOffer) -> NSImage? {
        guard let text = try? offer.text else { return nil }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        guard let output = filter.outputImage, let image = CIContext().createCGImage(output, from: output.extent)
        else { return nil }
        return NSImage(cgImage: image, size: output.extent.size)
    }
}

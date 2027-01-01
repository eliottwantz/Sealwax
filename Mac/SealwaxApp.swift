import CoreImage.CIFilterBuiltins
import SealwaxKit
import SwiftUI

@main
struct SealwaxApp: App {
    @State private var broker: Broker
    @State private var updates: Updates
    private let panel: RequestPanel

    init() {
        if CommandLine.arguments.contains("--check-notifications") { Self.checkNotifications() }
        #if DEBUG
        if Demo.current == nil { Installation.quitIfAlreadyRunning() }
        #else
        Installation.quitIfAlreadyRunning()
        #endif
        let broker = Broker()
        _broker = State(initialValue: broker)
        _updates = State(initialValue: Updates(broker: broker))
        panel = RequestPanel(broker: broker)
    }

    /// Prints this account's iCloud subscriptions and leftover messages, and quits, without disturbing a running copy.
    private static func checkNotifications() -> Never {
        Task.detached {
            do {
                print(try await Mailbox().describeSubscriptions().joined(separator: "\n"))
                print("messages:", try await Mailbox().messageNames())
            } catch { print(error) }
            exit(0)
        }
        dispatchMain()
    }

    private static var isDemo: Bool {
        #if DEBUG
        Demo.current != nil
        #else
        false
        #endif
    }

    private static var showsSecretsAtLaunch: Bool {
        #if DEBUG
        Demo.current == .secrets
        #else
        false
        #endif
    }

    private static var showsHistoryAtLaunch: Bool {
        #if DEBUG
        Demo.current == .empty || Demo.current == .loading
        #else
        false
        #endif
    }

    var body: some Scene {
        Window("Sealwax", id: "main") { MainView(broker: broker, updates: updates) }
            .windowResizability(.contentSize)
            .windowStyle(.hiddenTitleBar)
            // At login, show the window only if something is left to set up.
            .defaultLaunchBehavior(broker.vault == nil || Self.isDemo ? .presented : .suppressed)
            .restorationBehavior(.disabled)
        Window("Sealwax Secrets", id: "secrets") {
            SecretsView(store: broker.store, unlock: broker.unlock).frame(minWidth: 420, minHeight: 320)
        }
            .defaultSize(width: 520, height: 420)
            .defaultLaunchBehavior(Self.showsSecretsAtLaunch ? .presented : .suppressed)
            .restorationBehavior(.disabled)
        Window("Sealwax History", id: "history") { HistoryView(history: broker.history) }
            .defaultSize(width: 640, height: 480)
            .defaultLaunchBehavior(Self.showsHistoryAtLaunch ? .presented : .suppressed)
            .restorationBehavior(.disabled)
        MenuBarExtra("Sealwax", systemImage: broker.waiting.isEmpty ? "seal" : "seal.fill") {
            MenuContent(broker: broker, updates: updates)
        }
    }
}

struct MenuContent: View {
    let broker: Broker
    let updates: Updates
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        ForEach(broker.waiting) { Text("Waiting: \($0.summary)") }
        if !broker.waiting.isEmpty { Divider() }
        Button("Open Sealwax") {
            openWindow(id: "main")
            NSApp.activate()
        }
        Button("Secrets") {
            openWindow(id: "secrets")
            NSApp.activate()
        }
        .disabled(broker.vault == nil)
        Button("History") {
            openWindow(id: "history")
            NSApp.activate()
        }
        Button(updates.available.map { "Update to \($0)…" } ?? "Check for Updates…") { updates.check() }
            .disabled(!updates.canCheck)
        Divider()
        Button("Quit Sealwax") { NSApp.terminate(nil) }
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

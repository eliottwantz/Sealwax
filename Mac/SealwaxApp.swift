import CoreImage.CIFilterBuiltins
import SealwaxKit
import SwiftUI

@main
struct SealwaxApp: App {
    @NSApplicationDelegateAdaptor private var opening: Opening
    @State private var broker: Broker
    @State private var updates: Updates
    private let panel: RequestPanel

    init() {
        if CommandLine.arguments.contains("--check-notifications") { Self.checkNotifications() }
        #if DEBUG
        if CommandLine.arguments.contains("--check-room") { RoomCheck.start() }
        if Demo.current == nil { Installation.quitIfAlreadyRunning() }
        // Acts like a new Mac, to try the recovery key. iCloud and the iPhone keep theirs.
        if CommandLine.arguments.contains("--forget-this-mac") {
            for name in [SavedItem.vault, SavedItem.phone, SavedItem.macApproval, SavedItem.macIdentity, SavedItem.mlkem] {
                KeychainStore.delete(name)
            }
            exit(0)
        }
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
        Window("Sealwax", id: "main") { MainView(broker: broker, updates: updates).inDock() }
            .windowResizability(.contentSize)
            .windowStyle(.hiddenTitleBar)
            // Otherwise `Opening` shows it, when the user opens the app.
            .defaultLaunchBehavior(broker.vault == nil || Self.isDemo ? .presented : .suppressed)
            .restorationBehavior(.disabled)
        Window("Sealwax Secrets", id: "secrets") {
            SecretsView(store: broker.store, unlock: broker.unlock).frame(minWidth: 420, minHeight: 320).inDock()
        }
            .defaultSize(width: 520, height: 420)
            .defaultLaunchBehavior(Self.showsSecretsAtLaunch ? .presented : .suppressed)
            .restorationBehavior(.disabled)
        Window("Sealwax History", id: "history") { HistoryView(history: broker.history).inDock() }
            .defaultSize(width: 640, height: 480)
            .defaultLaunchBehavior(Self.showsHistoryAtLaunch ? .presented : .suppressed)
            .restorationBehavior(.disabled)
        MenuBarExtra {
            MenuContent(broker: broker, updates: updates)
        } label: {
            MenuIcon(opening: opening, isWaiting: !broker.waiting.isEmpty)
        }
    }
}

/// Shows the window when the user opens the app, also while it's running. It stays closed at login and after an update.
@MainActor @Observable
final class Opening: NSObject, NSApplicationDelegate {
    private static let quietKey = "opensQuietlyOnce"
    fileprivate var count = 0

    static func staysQuietOnce() { UserDefaults.standard.set(true, forKey: quietKey) }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let isQuiet = UserDefaults.standard.bool(forKey: Self.quietKey)
        UserDefaults.standard.removeObject(forKey: Self.quietKey)
        let event = NSAppleEventManager.shared().currentAppleEvent
        let isLogin = event?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem
        if !isQuiet && !isLogin { count += 1 }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        count += 1
        return false
    }
}

/// The one view that is always there, so it's the one that can open windows.
private struct MenuIcon: View {
    let opening: Opening
    let isWaiting: Bool
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Label("Sealwax", systemImage: isWaiting ? "seal.fill" : "seal")
            .onChange(of: opening.count, initial: true) { if opening.count > 0 { Dock.show("main", openWindow) } }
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
            open("main")
        }
        Button("Secrets") {
            open("secrets")
        }
        .disabled(broker.vault == nil)
        Button("History") {
            open("history")
        }
        Button(updates.available.map { "Update to \($0)…" } ?? "Check for Updates…") { updates.check() }
            .disabled(!updates.canCheck)
        Divider()
        Button("Quit Sealwax") { NSApp.terminate(nil) }
    }

    private func open(_ id: String) { Dock.show(id, openWindow) }
}

/// Sealwax is in the Dock and in Command-Tab while one of its windows is open, and only in the menu bar otherwise.
@MainActor
private enum Dock {
    static func show(_ id: String, _ openWindow: OpenWindowAction) {
        enter()
        openWindow(id: id)
        // Brings back a window that was already open, maybe minimized. A new one doesn't exist yet and comes up by itself.
        NSApp.windows.first { $0.identifier?.rawValue == id }?.makeKeyAndOrderFront(nil)
    }

    static func enter() {
        NSApp.setActivationPolicy(.regular)
        // `activate()` only asks, and macOS says no when it comes from a menu bar icon.
        NSApp.activate(ignoringOtherApps: true)
    }

    static func leave(closing window: NSWindow?) {
        let others = NSApp.windows.filter { $0 != window && $0.canBecomeMain && ($0.isVisible || $0.isMiniaturized) }
        if others.isEmpty { NSApp.setActivationPolicy(.accessory) }
    }
}

extension View {
    fileprivate func inDock() -> some View {
        onAppear { Dock.enter() }
            .onReceive(NotificationCenter.default.publisher(for: NSWindow.willCloseNotification)) {
                Dock.leave(closing: $0.object as? NSWindow)
            }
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

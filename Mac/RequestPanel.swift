import AppKit
import SealwaxKit
import SwiftUI

/// Floats in the top right corner while requests wait, without taking the keyboard from what you're doing.
@MainActor
final class RequestPanel {
    private let panel: NSPanel

    init(broker: Broker) {
        panel = NSPanel(
            contentRect: .zero, styleMask: [.titled, .nonactivatingPanel, .fullSizeContentView], backing: .buffered,
            defer: true)
        panel.title = "Sealwax request"
        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent = true
        panel.level = .floating
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        let content = NSHostingController(rootView: RequestList(broker: broker))
        content.sizingOptions = .preferredContentSize
        // The hidden title bar would leave an empty strip.
        content.safeAreaRegions = []
        panel.contentViewController = content
        broker.onWaitingChange = { [weak self] waiting in
            // The content has its new size on the next turn of the run loop.
            Task { if waiting { self?.show() } else { self?.panel.orderOut(nil) } }
        }
        // Requests differ in height, and a window grows upwards from its bottom edge.
        NotificationCenter.default.addObserver(forName: NSWindow.didResizeNotification, object: panel, queue: .main) {
            [weak self] _ in MainActor.assumeIsolated { self?.place() }
        }
        #if DEBUG
        if Demo.current != nil, !broker.waiting.isEmpty { Task { show() } }
        #endif
    }

    private func show() {
        panel.layoutIfNeeded()
        place()
        panel.orderFrontRegardless()
    }

    private func place() {
        if let area = NSScreen.main?.visibleFrame {
            panel.setFrameTopLeftPoint(NSPoint(x: area.maxX - panel.frame.width - 16, y: area.maxY - 16))
        }
    }
}

struct RequestList: View {
    let broker: Broker

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                SealImage(size: 30)
                Text(title).font(.title3.bold())
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 20).padding(.top, 18).padding(.bottom, 14)
            RequestBrowser(
                requests: broker.waiting, approveSymbol: broker.hasTouchID ? "touchid" : nil,
                deny: { broker.deny($0) }, approve: { request in Task { await broker.approve(request) } })
            if broker.phoneNeedsUnlock { PhoneUnlockNote(broker: broker).padding(.horizontal, 20).padding(.bottom, 16) }
            if let problem = broker.problem {
                ProblemNote(text: problem).padding(.horizontal, 20).padding(.bottom, 16)
            }
        }
        .frame(width: 460)
        .fixedSize()
    }

    private var title: String {
        let count = broker.waiting.count
        if count > 1 { return "\(count) requests" }
        return broker.waiting.first.map { $0.secrets.count > 1 ? "Use \($0.secrets.count) secrets?" : "Use a secret?" } ?? ""
    }
}

struct ProblemNote: View {
    let text: String
    var body: some View {
        Label {
            Text(text).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

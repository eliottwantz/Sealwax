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
        #if DEBUG
        if Demo.current != nil, !broker.waiting.isEmpty { Task { show() } }
        #endif
    }

    private func show() {
        panel.layoutIfNeeded()
        if let area = NSScreen.main?.visibleFrame {
            panel.setFrameTopLeftPoint(NSPoint(x: area.maxX - panel.frame.width - 16, y: area.maxY - 16))
        }
        panel.orderFrontRegardless()
    }
}

struct RequestList: View {
    let broker: Broker

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 10) {
                    SealImage(size: 30)
                    Text(broker.waiting.count > 1 ? "\(broker.waiting.count) requests" : "Use a secret?").font(.headline)
                }
                ForEach(broker.waiting) { request in
                    VStack(alignment: .leading, spacing: 20) {
                        RequestDetails(request: request)
                        buttons(request)
                    }
                    .fixedSize(horizontal: false, vertical: true)
                    if request.id != broker.waiting.last?.id { Divider() }
                }
                if let problem = broker.problem { ProblemNote(text: problem) }
            }
            .padding(20)
            .frame(width: 400, alignment: .leading)
        }
        .scrollBounceBehavior(.basedOnSize)
        .frame(maxHeight: 640)
        .fixedSize()
    }

    /// After the whole command, so that a long one has to be scrolled past.
    private func buttons(_ request: AccessRequest) -> some View {
        HStack(spacing: 10) {
            Button("Deny") { broker.deny(request) }.buttonStyle(QuietButtonStyle())
            if broker.access?.opensWithTouchID == true {
                Button { Task { await broker.approve(request) } } label: {
                    HStack(spacing: 6) { Image(systemName: "touchid").accessibilityHidden(true); Text("Approve") }
                }
                .buttonStyle(MainButtonStyle())
            } else {
                Text("Approve on your iPhone").foregroundStyle(.secondary).frame(maxWidth: .infinity)
            }
        }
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

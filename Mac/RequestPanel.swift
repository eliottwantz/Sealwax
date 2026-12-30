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
        panel.contentViewController = content
        broker.onWaitingChange = { [weak self] waiting in
            // The content has its new size on the next turn of the run loop.
            Task { if waiting { self?.show() } else { self?.panel.orderOut(nil) } }
        }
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
            VStack(alignment: .leading, spacing: 20) {
                ForEach(broker.waiting) { request in
                    VStack(alignment: .leading, spacing: 10) {
                        ForEach(request.secrets, id: \.variable) { secret in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(secret.name).font(.headline)
                                Text("as $\(secret.variable)").font(.footnote).foregroundStyle(.secondary)
                            }
                        }
                        Text(request.displayCommand).font(.callout.monospaced()).textSelection(.enabled)
                        Text("In \(request.directory)")
                            .font(.footnote).foregroundStyle(.secondary)
                        HStack {
                            Button("Deny", role: .destructive) { broker.deny(request) }
                            Spacer()
                            if broker.access?.opensWithTouchID == true {
                                Button("Approve", systemImage: "touchid") { Task { await broker.approve(request) } }
                                    .buttonStyle(.borderedProminent)
                            } else {
                                Text("Approve on your iPhone").foregroundStyle(.secondary)
                            }
                        }
                    }
                    .fixedSize(horizontal: false, vertical: true)
                }
                if let problem = broker.problem { Text(problem).foregroundStyle(.red) }
            }
            .padding(20)
            .frame(width: 400, alignment: .leading)
        }
        .scrollBounceBehavior(.basedOnSize)
        .frame(maxHeight: 600)
        .fixedSize()
    }
}

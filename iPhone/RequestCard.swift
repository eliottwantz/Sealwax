import SealwaxKit
import SwiftUI

/// One request. The buttons come after the whole command, so a long one can't be approved without scrolling past it.
struct RequestCard: View {
    let incoming: IncomingRequest
    let approver: Approver
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            RequestDetails(request: incoming.request, showsMac: true)
            buttons
        }
        .padding(20)
        .background(Color(.secondarySystemGroupedBackground), in: .rect(cornerRadius: 28))
    }

    private var buttons: some View {
        let answering = approver.answering?.id == incoming.id ? approver.answering : nil
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(spacing: 12)) : AnyLayout(HStackLayout(spacing: 12))
        return layout {
            Button { Task { await approver.deny(incoming) } } label: {
                BusyLabel(title: "Deny", busy: answering?.approved == false)
            }
            .buttonStyle(QuietButtonStyle())
            Button { Task { await approver.approve(incoming) } } label: {
                BusyLabel(title: "Approve", symbol: "faceid", busy: answering?.approved == true)
            }
            .buttonStyle(MainButtonStyle())
        }
    }
}

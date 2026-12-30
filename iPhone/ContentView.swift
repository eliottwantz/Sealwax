import SealwaxKit
import SwiftUI
import VisionKit

struct ContentView: View {
    let approver: Approver
    @State private var scanning = false

    var body: some View {
        NavigationStack {
            List {
                if let problem = approver.problem {
                    Text(problem).foregroundStyle(.red)
                }
                ForEach(approver.requests) { RequestCard(incoming: $0, approver: approver) }
            }
            .overlay {
                if approver.macKey == nil {
                    ContentUnavailableView {
                        Label("Pair your Mac", systemImage: "seal")
                    } description: {
                        Text("Open Sealwax on your Mac and scan the code it shows.")
                    } actions: {
                        Button("Scan Code") { scanning = true }.buttonStyle(.borderedProminent)
                    }
                } else if approver.requests.isEmpty, approver.problem == nil {
                    ContentUnavailableView("Nothing to approve", systemImage: "seal")
                }
            }
            .refreshable { await approver.refresh() }
            .navigationTitle("Sealwax")
            .toolbar {
                if approver.macKey != nil {
                    Button("Pair Again", systemImage: "qrcode.viewfinder") { scanning = true }
                }
            }
        }
        .disabled(approver.busy)
        .sheet(isPresented: $scanning) {
            Scanner { text in
                scanning = false
                Task { await approver.pair(with: text) }
            }
            .ignoresSafeArea()
        }
    }
}

struct RequestCard: View {
    let incoming: IncomingRequest
    let approver: Approver

    var body: some View {
        let request = incoming.request
        VStack(alignment: .leading, spacing: 12) {
            ForEach(request.secrets, id: \.variable) { secret in
                VStack(alignment: .leading, spacing: 2) {
                    Text(secret.name).font(.headline)
                    Text("as $\(secret.variable)").font(.footnote).foregroundStyle(.secondary)
                }
            }
            Text(request.displayCommand).font(.callout.monospaced()).textSelection(.enabled)
            Text("In \(request.directory), on \(request.macName)")
                .font(.footnote).foregroundStyle(.secondary)
            if !request.files.isEmpty {
                Text("Runs only if unchanged: \(request.files.map(\.path).joined(separator: ", "))")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            Text("Asked \(request.createdAt, style: .relative) ago").font(.footnote).foregroundStyle(.secondary)
            HStack {
                Button("Deny", role: .destructive) { Task { await approver.deny(incoming) } }
                    .buttonStyle(.bordered)
                Spacer()
                Button { Task { await approver.approve(incoming) } } label: {
                    // Not a Label: inside a list its icon takes the tint color and vanishes on the button.
                    HStack { Image(systemName: "faceid"); Text("Approve") }
                }
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(.vertical, 6)
    }
}

struct Scanner: UIViewControllerRepresentable {
    let found: (String) -> Void

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])])
        scanner.delegate = context.coordinator
        try? scanner.startScanning()
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {}
    func makeCoordinator() -> Coordinator { Coordinator(found: found) }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let found: (String) -> Void
        private var done = false
        init(found: @escaping (String) -> Void) { self.found = found }

        func dataScanner(_ scanner: DataScannerViewController, didAdd items: [RecognizedItem], allItems: [RecognizedItem]) {
            for case .barcode(let code) in items {
                guard !done, let text = code.payloadStringValue, text.hasPrefix("sealwax-pair:") else { continue }
                done = true
                scanner.stopScanning()
                found(text)
            }
        }
    }
}

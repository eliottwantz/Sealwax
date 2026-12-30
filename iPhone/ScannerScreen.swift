import AVFoundation
import SwiftUI
import VisionKit

/// The camera with a way out, and an explanation when the camera is off for Sealwax.
struct ScannerScreen: View {
    let found: (String) -> Void
    @State private var allowed: Bool?
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL

    var body: some View {
        NavigationStack {
            Group {
                if allowed == true, DataScannerViewController.isSupported {
                    Scanner(found: found)
                        .ignoresSafeArea()
                        .safeAreaInset(edge: .bottom) {
                            Text("Point the camera at the code in Sealwax on your Mac.")
                                .font(.subheadline).multilineTextAlignment(.center)
                                .padding(.horizontal, 20).padding(.vertical, 14)
                                .glassEffect(in: .capsule)
                                .padding(24)
                        }
                } else if allowed != nil {
                    ContentUnavailableView {
                        Label("No camera", systemImage: "camera")
                    } description: {
                        Text("Sealwax needs the camera to scan the code on your Mac.")
                    } actions: {
                        Button("Open Settings") {
                            if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel", role: .cancel) { dismiss() } }
            }
            .navigationTitle("Scan Code")
            .navigationBarTitleDisplayMode(.inline)
        }
        .task { allowed = await AVCaptureDevice.requestAccess(for: .video) }
    }
}

private struct Scanner: UIViewControllerRepresentable {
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

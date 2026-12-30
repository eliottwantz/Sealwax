import CoreImage.CIFilterBuiltins
import SealwaxKit
import SwiftUI

@main
struct SealwaxApp: App {
    @State private var broker = Broker()

    var body: some Scene {
        Window("Sealwax", id: "main") { MainView(broker: broker) }
            .windowResizability(.contentSize)
        MenuBarExtra("Sealwax", systemImage: broker.waiting.isEmpty ? "seal" : "seal.fill") {
            MenuContent(broker: broker)
        }
    }
}

struct MenuContent: View {
    let broker: Broker
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        ForEach(broker.waiting) { Text("Waiting: \($0.reference)") }
        Button("Open Sealwax") {
            openWindow(id: "main")
            NSApp.activate()
        }
        Button("Quit Sealwax") { NSApp.terminate(nil) }
    }
}

struct MainView: View {
    let broker: Broker
    @State private var token = ""

    var body: some View {
        VStack(spacing: 16) {
            if let offer = broker.offer, let code = QRCode.image(offer) {
                Text("Pair your iPhone").font(.title2.bold())
                Text("Open Sealwax on your iPhone and scan this code.").foregroundStyle(.secondary)
                Image(nsImage: code).interpolation(.none).resizable().frame(width: 260, height: 260)
            } else if let phone = broker.phone {
                Text("Paired with \(phone.name)").font(.title2.bold())
                if broker.access != nil {
                    Label("1Password is connected", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                } else {
                    Text("Paste the token of a 1Password service account that can only read the Sealwax vault. Sealwax locks it with your iPhone's key and can't show it again.")
                        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    SecureField("Service account token", text: $token)
                    Button("Connect 1Password") {
                        broker.connect(token: token)
                        token = ""
                    }
                    .buttonStyle(.borderedProminent).disabled(token.isEmpty)
                }
            } else {
                Text("No iPhone is paired").font(.title2.bold())
                Button("Pair iPhone") { Task { await broker.pair() } }.buttonStyle(.borderedProminent)
            }
            if let problem = broker.problem {
                Text(problem).foregroundStyle(.red).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .multilineTextAlignment(.center)
        .padding(28)
        .frame(width: 400)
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

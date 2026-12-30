#if DEBUG
import CryptoKit
import Foundation
import SealwaxKit

/// Made-up data for looking at every screen without a Mac, iCloud or Face ID. Start with `-demo one`.
/// It isn't in release builds.
enum Demo: String {
    case unpaired, loading, empty, one, several, long, problem

    static let current = UserDefaults.standard.string(forKey: "demo").flatMap(Demo.init)
    private static let mac = P256.KeyAgreement.PrivateKey()

    var macKey: DevicePublicKey? { self == .unpaired ? nil : Self.mac.publicKey }
    var problem: String? { self == .problem ? "The Internet connection appears to be offline." : nil }

    var requests: [IncomingRequest] {
        let one = (["GITHUB_TOKEN": "GitHub/token"], ["/usr/local/bin/gh", "release", "create", "v1.2.0"])
        let two = (
            ["API_KEY": "App Store Connect/API/private key", "ISSUER": "App Store Connect/API/issuer"],
            ["/bin/sh", "-c", #"./release.sh --notarize --key "$API_KEY" --issuer "$ISSUER""#]
        )
        let long = (
            ["DEPLOYMENT_DATABASE_PASSWORD": "Production Database With a Long Name/connection/password"],
            ["/usr/bin/env", "python3", "-c"] + (1...14).map { "print('step \($0) of a long made-up script')" }
        )
        return switch self {
        case .unpaired, .loading, .empty, .problem: []
        case .one: [Self.request(one.0, one.1)]
        case .several: [Self.request(two.0, two.1), Self.request(one.0, one.1)]
        case .long: [Self.request(long.0, long.1)]
        }
    }

    private static func request(_ secrets: [String: String], _ command: [String]) -> IncomingRequest {
        typealias Pair = HybridKey<P256.KeyAgreement.PrivateKey, MLKEM768.PrivateKey>
        let phone = Pair(p256: .init(), mlkem: try! .init())
        let out = try! OutgoingRequest(
            item: VaultItem(name: "Demo", secret: Data("made-up".utf8), approvalKey: phone.publicKey),
            secrets: secrets.sorted { $0.key < $1.key }
                .map { SecretUse(variable: $0.key, reference: "op://Sealwax/" + $0.value) },
            command: command, directory: "/Users/me/Dev/Example",
            files: JSONDecoder().decode(
                [FileFingerprint].self, from: Data(#"[{"path":"\#(command[0])","hash":"AA=="}]"#.utf8)),
            macName: "My MacBook Pro", lifetime: 3600, replyKey: Pair(p256: .init(), mlkem: .init()),
            now: .now - 44)
        let box = try! out.sealed(
            from: mac,
            to: PairedPhone(
                name: "Demo", inboxKey: phone.p256.publicKey, approvalKey: phone.p256.publicKey,
                mlkemKey: phone.mlkem.publicKey))
        return try! IncomingRequest(box, id: out.request.id, inboxKey: phone, macKey: mac.publicKey)
    }
}
#endif

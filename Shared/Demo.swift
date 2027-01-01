#if DEBUG
import CryptoKit
import Foundation
import SealwaxKit

/// Made-up data for looking at every screen without iCloud, the keychain or a second device. Start with `-demo one`.
/// It isn't in release builds.
enum Demo: String {
    case unpaired, pairing, confirm, vault, secrets, loading, empty, one, outside, stdin, sign, several, long, problem

    static let current = UserDefaults.standard.string(forKey: "demo").flatMap(Demo.init)
    static let mac = P256.KeyAgreement.PrivateKey()

    var macKey: DevicePublicKey? { self == .unpaired ? nil : Self.mac.publicKey }
    var problem: String? { self == .problem ? "The Internet connection appears to be offline." : nil }

    var requests: [IncomingRequest] {
        let one = (["GITHUB_TOKEN": "GitHub token"], ["/usr/local/bin/gh", "release", "create", "v1.2.0"])
        let two = (
            ["API_KEY": "App Store Connect key", "ISSUER": "App Store Connect issuer"],
            ["/bin/sh", "-c", #"./release.sh --notarize --key "$API_KEY" --issuer "$ISSUER""#]
        )
        let long = (
            ["DEPLOYMENT_DATABASE_PASSWORD": "Example database password", "API_KEY": "Example API key",
             "SIGNING_KEY_PASSPHRASE": "Production signing passphrase"],
            ["/bin/sh", "-c", """
                set -eu
                for name in API_KEY DEPLOYMENT_DATABASE_PASSWORD SIGNING_KEY_PASSPHRASE; do
                  eval "value=\\$$name"
                  test -n "$value" && echo "$name is set"
                done

                """ + (1...14).map { "echo \"Step \($0): a line of a long made-up script\"" }.joined(separator: "\n")
                + "\ncurl -H \"Authorization: ${API_KEY}\" https://example.com/a/rather/long/address/that/has/to/wrap/somewhere"
                + "\necho internationalization_configurationmanagement_infrastructuredocumentation"]
        )
        return switch self {
        case .unpaired, .pairing, .confirm, .vault, .secrets, .loading, .empty, .problem: []
        case .one: [Self.request(one.0, one.1)]
        case .outside: [Self.request(one.0, one.1, inRoom: false)]
        case .stdin: [Self.request(["": "GitHub token"], ["/usr/local/bin/gh", "auth", "login", "--with-token"])]
        case .sign: [Self.signing()]
        case .several: [Self.request(two.0, two.1), Self.request(one.0, one.1)]
        case .long: [Self.request(long.0, long.1)]
        }
    }

    private typealias Pair = HybridKey<P256.KeyAgreement.PrivateKey, MLKEM768.PrivateKey>
    private static let phoneKey = Pair(p256: .init(), mlkem: try! .init())
    static let phone = PairedPhone(
        name: "My iPhone", inboxKey: phoneKey.p256.publicKey, approvalKey: phoneKey.p256.publicKey,
        mlkemKey: phoneKey.mlkem.publicKey)
    static let sampleVault: Vault = {
        var vault = Vault(recovery: phoneKey.publicKey)
        vault.setKey(phoneKey.publicKey, of: .phone)
        vault.setKey(phoneKey.publicKey, of: .mac)
        for name in [
            "GitHub token", "App Store Connect key", "App Store Connect issuer", "Example database password", "Example API key",
            "Production signing passphrase",
        ] { try! vault.add(name: name, kind: .value, secret: Data("made-up".utf8), runsOutside: name == "GitHub token") }
        try! vault.createSigningKey(name: "Example update key")
        return vault
    }()

    private static func signing() -> IncomingRequest {
        let file = #"{"path":"/Users/me/Dev/Example/build/Example 1.4.dmg","size":18350211,"hash":"\#(Data(SHA256.hash(data: Data("x".utf8))).base64EncodedString())"}"#
        let out = try! OutgoingRequest(
            vault: sampleVault, secrets: [SecretUse(variable: nil, name: "Example update key")], command: [],
            directory: "/Users/me/Dev/Example",
            signing: JSONDecoder().decode(SigningRequest.self, from: Data(#"{"files":[\#(file)],"format":"base64"}"#.utf8)),
            macName: "My MacBook Pro", lifetime: 3600, replyKey: Pair(p256: .init(), mlkem: .init()), now: .now - 12)
        return try! IncomingRequest(
            out.sealed(from: mac, to: phone), id: out.request.id, inboxKey: phoneKey, macKey: mac.publicKey, channel: phone.channel)
    }

    private static func request(_ secrets: [String: String], _ command: [String], inRoom: Bool = true) -> IncomingRequest {
        let hash = #""hash":"AA==""#
        let room = #"{"items":[{"path":"/opt/homebrew/bin/gh","isTool":true,"size":51200000,\#(hash)},{"path":"build/Example.zip","isTool":false,"size":18350211,\#(hash)},{"path":"scripts","isTool":false,"fileCount":12,"size":48211,\#(hash)}],"results":["build/release.json"],"sites":[{"host":"api.github.com","port":443},{"host":"uploads.github.com","port":443}]}"#
        let out = try! OutgoingRequest(
            vault: sampleVault,
            secrets: secrets.sorted { $0.key < $1.key }
                .map { SecretUse(variable: $0.key.isEmpty ? nil : $0.key, name: $0.value) },
            command: inRoom && command[0].hasSuffix("/gh") ? ["tools/gh"] + command.dropFirst() : command, directory: "/Users/me/Dev/Example",
            environment: secrets.count == 2 ? ["NODE_ENV": "production"] : [:],
            files: inRoom ? [] : JSONDecoder().decode(
                [FileFingerprint].self, from: Data(#"[{"path":"\#(command[0])","hash":"AA=="}]"#.utf8)),
            room: inRoom ? JSONDecoder().decode(RoomRequest.self, from: Data(room.utf8)) : nil,
            macName: "My MacBook Pro", lifetime: 3600, replyKey: Pair(p256: .init(), mlkem: .init()),
            now: .now - 44)
        let box = try! out.sealed(from: mac, to: phone)
        return try! IncomingRequest(box, id: out.request.id, inboxKey: phoneKey, macKey: mac.publicKey, channel: phone.channel)
    }
}

#if os(macOS)
extension Demo {
    var history: [HistoryEntry] {
        let samples: [(Double, String, String, HistoryEntry.Outcome, String?, Int32?, String?)] = [
            (0.1, "GitHub token", "/usr/local/bin/gh release create v1.2.0", .ran, "Touch ID", 0, nil),
            (2, "App Store Connect key", "/bin/sh ./release.sh --notarize", .ran, "My iPhone", 1, nil),
            (20, "GitHub token", "/usr/bin/curl https://example.com/upload", .denied, "My iPhone", nil, nil),
            (26, "Example API key", "/usr/bin/make deploy", .expired, nil, nil, nil),
            (50, "Example API key", "/usr/bin/make deploy", .failed, "Touch ID", nil,
             "Not run: /Users/me/Dev/Example/Makefile changed after the request."),
        ]
        return self == .empty ? [] : samples.map {
            HistoryEntry(
                id: UUID(), date: .now - $0.0 * 3600,
                secrets: [SecretUse(variable: "TOKEN", name: $0.1)], command: $0.2,
                directory: "/Users/me/Dev/Example", outcome: $0.3, device: $0.4, exitCode: $0.5, reason: $0.6)
        }
    }
}
#endif
#endif

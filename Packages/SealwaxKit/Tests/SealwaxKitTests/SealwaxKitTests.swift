import CloudKit
import CryptoKit
import Foundation
import Testing
@testable import SealwaxKit

typealias SoftKey = P256.KeyAgreement.PrivateKey
typealias SoftPair = HybridKey<SoftKey, MLKEM768.PrivateKey>

extension HybridKey where P == SoftKey, M == MLKEM768.PrivateKey {
    static func make() -> SoftPair { SoftPair(p256: SoftKey(), mlkem: try! MLKEM768.PrivateKey()) }
}

struct Devices {
    let mac = SoftKey(), inbox: SoftPair, approval: SoftPair, touch = SoftPair.make()
    /// Holds one secret, "Test".
    var vault: Vault
    let phone: PairedPhone

    init() throws {
        let mlkem = try MLKEM768.PrivateKey()
        inbox = SoftPair(p256: SoftKey(), mlkem: mlkem)
        approval = SoftPair(p256: SoftKey(), mlkem: mlkem)
        phone = PairedPhone(
            name: "Test", inboxKey: inbox.p256.publicKey, approvalKey: approval.p256.publicKey, mlkemKey: mlkem.publicKey)
        vault = Vault(recovery: SoftPair.make().publicKey)
        vault.setKey(touch.publicKey, of: .mac)
        vault.setKey(approval.publicKey, of: .phone)
        try vault.add(name: "Test", kind: .value, secret: Data("made-up value".utf8))
    }

    func request(
        _ secrets: [SecretUse] = [SecretUse(variable: "TEST", name: "Test")], _ command: [String] = ["/bin/echo", "hi"],
        environment: [String: String] = [:], lifetime: TimeInterval = 3600,
        room: RoomRequest? = RoomRequest(items: [], results: [], sites: [])
    ) throws -> OutgoingRequest<SoftKey, MLKEM768.PrivateKey> {
        try OutgoingRequest(
            vault: vault, secrets: secrets, command: command, directory: "/tmp", environment: environment, room: room, macName: "Mac",
            lifetime: lifetime, replyKey: .make())
    }

    func receive(_ out: OutgoingRequest<SoftKey, MLKEM768.PrivateKey>) throws -> IncomingRequest {
        try IncomingRequest(out.sealed(from: mac, to: phone), id: out.request.id, inboxKey: inbox, macKey: mac.publicKey, channel: phone.channel)
    }

    func ask() throws -> (OutgoingRequest<SoftKey, MLKEM768.PrivateKey>, IncomingRequest) {
        let out = try request()
        return (out, try receive(out))
    }
}

private let made = ["Test": Data("made-up value".utf8)]

@Test func approvalUnlocksTheSecret() throws {
    let d = try Devices()
    let (out, incoming) = try d.ask()
    #expect(try out.secrets(from: incoming.approve(with: d.approval), phone: d.phone, approvalKey: d.approval.publicKey) == made)
}

@Test func denialReleasesNothing() throws {
    let d = try Devices()
    let (out, incoming) = try d.ask()
    #expect(throws: SealwaxError.denied) { try out.secrets(from: incoming.deny(with: d.inbox), phone: d.phone, approvalKey: d.approval.publicKey) }
}

@Test func anAnswerWorksForItsOwnRequestOnly() throws {
    let d = try Devices()
    let (_, first) = try d.ask()
    let (second, _) = try d.ask()
    let answer = try first.approve(with: d.approval)
    #expect(throws: (any Error).self) { try second.secrets(from: answer, phone: d.phone, approvalKey: d.approval.publicKey) }
}

/// Breaking one of the two algorithms must not be enough.
@Test func bothKeysAreNeededToOpenABox() throws {
    let key = SoftPair.make(), sender = SoftKey(), data = Data("made-up value".utf8), context = Data("c".utf8), channel = Data(repeating: 1, count: 32)
    let onlyP256 = SoftPair(p256: key.p256, mlkem: try MLKEM768.PrivateKey())
    let onlyMLKEM = SoftPair(p256: SoftKey(), mlkem: key.mlkem)
    let plain = try Sealing.seal(data, to: key.publicKey, for: .item, context: context)
    let signed = try Sealing.seal(data, to: key.publicKey, from: sender, channel: channel, for: .request, context: context)
    #expect(try Sealing.open(plain, with: key, for: .item, context: context) == data)
    #expect(try Sealing.open(signed, with: key, from: sender.publicKey, channel: channel, for: .request, context: context) == data)
    for half in [onlyP256, onlyMLKEM] {
        #expect(throws: (any Error).self) { try Sealing.open(plain, with: half, for: .item, context: context) }
        #expect(throws: (any Error).self) {
            try Sealing.open(signed, with: half, from: sender.publicKey, channel: channel, for: .request, context: context)
        }
    }
    var stripped = signed
    stripped.mlkemCiphertext = nil
    #expect(throws: SealwaxError.protocolError) {
        try Sealing.open(stripped, with: key, from: sender.publicKey, channel: channel, for: .request, context: context)
    }
    // Knowing the sender's key isn't enough without the secret from pairing.
    let other = Data(repeating: 2, count: 32)
    #expect(throws: (any Error).self) { try Sealing.open(signed, with: key, from: sender.publicKey, channel: other, for: .request, context: context) }
}

@Test func onlyTheApprovalKeyApproves() throws {
    let d = try Devices()
    let (_, incoming) = try d.ask()
    #expect(throws: (any Error).self) { try incoming.approve(with: d.inbox) }
    #expect(throws: (any Error).self) { try incoming.approve(with: .make()) }
}

@Test func aRequestFromAnotherMacIsRefused() throws {
    let d = try Devices()
    let (out, _) = try d.ask()
    let forged = try out.sealed(from: SoftKey(), to: d.phone)
    #expect(throws: (any Error).self) {
        try IncomingRequest(forged, id: out.request.id, inboxKey: d.inbox, macKey: d.mac.publicKey, channel: d.phone.channel)
    }
}

@Test func expiredRequestsAreRefusedOnBothSides() throws {
    let d = try Devices()
    let (out, incoming) = try d.ask()
    let late = Date.now + 3601
    #expect(throws: SealwaxError.expired) { try incoming.approve(with: d.approval, now: late) }
    let answer = try incoming.approve(with: d.approval)
    #expect(throws: SealwaxError.expired) { try out.secrets(from: answer, phone: d.phone, approvalKey: d.approval.publicKey, now: late) }
}

@Test func pairingNeedsTheCodeOnTheScreen() throws {
    let d = try Devices()
    let offer = PairingOffer(macKey: d.mac.publicKey)
    let scanned = try PairingOffer(text: offer.text)
    let box = try d.phone.sealed(for: scanned)
    #expect(try PairedPhone.open(box, offer: offer, macKey: d.mac).approvalKey == d.phone.approvalKey)
    var guessed = offer
    guessed.code = Data(repeating: 0, count: 32)
    let forged = try d.phone.sealed(for: guessed)
    #expect(throws: (any Error).self) { try PairedPhone.open(forged, offer: offer, macKey: d.mac) }
}

@Test func outputIsMaskedAcrossReads() {
    let secret = Data("s3cret-value".utf8)
    let text = "a s3cret-value b \(secret.base64EncodedString()) c"
    for size in 1...text.utf8.count {
        var masker = Masker(secrets: [secret])
        var output = Data()
        var rest = Data(text.utf8)[...]
        while !rest.isEmpty { output += masker.mask(Data(rest.prefix(size))); rest = rest.dropFirst(size) }
        output += masker.finish()
        #expect(String(decoding: output, as: UTF8.self) == "a <secret> b <secret> c")
    }
}

@Test func hiddenCharactersAreShown() throws {
    let out = try Devices().request([SecretUse(variable: "TEST", name: "Test")], ["/bin/sh", "-c", "a\nb\tc\rd\u{202E}e"])
    #expect(out.request.displayCommand == "/bin/sh -c 'a\nb\tc\\u{d}d\\u{202e}e'")
}

@Test func touchIDUnlocksTheSecretWithoutThePhone() throws {
    let d = try Devices(), out = try d.request(lifetime: 60)
    #expect(try out.secrets(approvedWith: d.touch) == made)
    #expect(throws: (any Error).self) { try out.secrets(approvedWith: SoftPair.make()) }
    #expect(throws: SealwaxError.expired) { try out.secrets(approvedWith: d.touch, now: .now + 61) }
    var phoneOnly = try Devices()
    phoneOnly.vault.setKey(nil, of: .mac)
    try phoneOnly.vault.relock(with: phoneOnly.approval)
    #expect(throws: (any Error).self) { try phoneOnly.request().secrets(approvedWith: phoneOnly.touch) }
}

/// A folder with made-up files, removed at the end.
final class Folder {
    let url = URL.temporaryDirectory.appending(path: UUID().uuidString)
    var path: String { url.path(percentEncoded: false) }
    init() throws { try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true) }
    deinit { try? FileManager.default.removeItem(at: url) }
    func write(_ name: String, _ text: String) throws {
        let file = url.appending(path: name)
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: file)
    }
    func lock(_ command: String..., environment: [String: String] = [:]) throws -> LockedFiles {
        try LockedFiles(command: command, directory: path, environment: environment, home: path + "/home")
    }
}

@Test func aChangedScriptIsNoticed() throws {
    let folder = try Folder()
    try folder.write("release.sh", "echo good")
    let locked = try folder.lock("/bin/sh", "release.sh", "--flag", "missing.txt", ".")
    #expect(locked.files.map { URL(filePath: $0.path).lastPathComponent } == ["sh", "release.sh"])
    try locked.check()
    try folder.write("release.sh", "echo evil")
    #expect(throws: SealwaxError.self) { try locked.check() }
    try FileManager.default.removeItem(at: folder.url.appending(path: "release.sh"))
    #expect(throws: SealwaxError.self) { try locked.check() }
}

/// The file that is shown and checked must be the one that the command opens.
@Test func linksAreFollowedLikeTheCommandDoes() throws {
    let folder = try Folder()
    try folder.write("release.sh", "echo good")
    try folder.write("other/release.sh", "echo evil")
    try folder.write("other/sub/file", "")
    let link = folder.url.appending(path: "link")
    try FileManager.default.createSymbolicLink(at: link, withDestinationURL: folder.url.appending(path: "other/sub"))
    let locked = try folder.lock("/bin/sh", "link/../release.sh")
    #expect(locked.files[1].path.hasSuffix("/other/release.sh"))
    try locked.check()
    try FileManager.default.removeItem(at: link)
    try FileManager.default.createSymbolicLink(at: link, withDestinationURL: folder.url.appending(path: "other"))
    #expect(throws: SealwaxError.self) { try locked.check() }
}

@Test func aFileThatAppearsLaterIsNoticed() throws {
    let folder = try Folder()
    let locked = try folder.lock("/bin/sh", "later.sh")
    try locked.check()
    try folder.write("later.sh", "echo evil")
    #expect(throws: SealwaxError.self) { try locked.check() }
}

@Test func filesInOptionsAreLocked() throws {
    let folder = try Folder()
    for name in ["a", "b", "c"] { try folder.write(name, name) }
    let locked = try folder.lock("/bin/sh", "--file=a", "@b", "--data=@c")
    #expect(locked.files.dropFirst().map { URL(filePath: $0.path).lastPathComponent } == ["a", "b", "c"])
}

@Test func filesNamedInOtherWaysAreLocked() throws {
    let folder = try Folder()
    for name in ["home/a", "b", "c", "d", "e", "f"] { try folder.write(name, name) }
    let locked = try folder.lock(
        "/bin/sh", "--config=~/a", "-Ib", "x.jar:c", "-c", "FOO=1 ./d --flag && echo", environment: ["CONFIG": "e", "LIST": "x:f"])
    #expect(Set(locked.files.dropFirst().map { URL(filePath: $0.path).lastPathComponent }) == ["a", "b", "c", "d", "e", "f"])
    try locked.check()
    try folder.write("home/a", "evil")
    #expect(throws: SealwaxError.self) { try locked.check() }
}

@Test func pipesAndDevicesAreRefused() throws {
    let folder = try Folder()
    #expect(mkfifo(folder.path + "/deploy.sh", 0o600) == 0)
    #expect(throws: SealwaxError.self) { try folder.lock("/bin/bash", "deploy.sh") }
    #expect(throws: SealwaxError.self) { try folder.lock("/bin/bash", "/dev/ptmx") }
    try folder.lock("/bin/sh", "-c", "echo a > /dev/null 2>/dev/stderr", "/dev/fd/3").check()
    let locked = try folder.lock("/bin/bash", "later.sh")
    #expect(mkfifo(folder.path + "/later.sh", 0o600) == 0)
    #expect(throws: SealwaxError.self) { try locked.check() }
}

@Test func oneSecretCanGoToStandardInput() throws {
    let input = SecretUse(variable: nil, name: "One/key"), other = SecretUse(variable: "TOKEN", name: "Two/key")
    try SecretUse.check([input, other])
    try SecretUse.check(["A": "1"], besides: [input])
    #expect(throws: SealwaxError.self) { try SecretUse.check([input, SecretUse(variable: nil, name: "Two/key")]) }
    #expect(throws: SealwaxError.self) { try SecretUse.check([SecretUse(variable: "", name: "One/key")]) }
    #expect(try JSONDecoder().decode([SecretUse].self, from: JSONEncoder().encode([input, other])) == [input, other])
}

@Test func aSecretCantSteerPrograms() throws {
    func check(_ name: String) throws { try SecretUse.check([SecretUse(variable: name, name: "One/key")]) }
    for name in ["PATH", "HOME", "BASH_ENV", "GIT_SSH_COMMAND", "NODE_OPTIONS", "DYLD_INSERT_LIBRARIES", "xcrun_db"] {
        #expect(throws: SealwaxError.self) { try check(name) }
    }
    for name in ["API_KEY", "GH_TOKEN", "NODE_AUTH_TOKEN", "SPARKLE_KEY", "AWS_SECRET_ACCESS_KEY", "DATABASE_URL"] { try check(name) }
}

@Test func aLongVariableCantHideTheCommandInThePrompt() throws {
    let out = try Devices().request([SecretUse(variable: "TEST", name: "Test")], ["/bin/sh", "x.sh"], environment: ["A": String(repeating: "x", count: 200)])
    #expect(out.request.shortCommand == "/bin/sh x.sh (added variables: 1)")
}

@Test func lookalikesAreSpelledOut() {
    #expect(Visible.text("rele\u{430}se.sh") == "rele\\u{430}se.sh")
    #expect(Visible.text("\u{FF21}bc \u{5D0}") == "\\u{ff21}bc \\u{5d0}")
    #expect(Visible.text("a" + String(repeating: "\u{301}", count: 5)) == "a\u{301}\u{301}\u{301}\\u{301}\\u{301}")
    #expect(Visible.text("/Документы/café/日本/Ελλάδα.txt") == "/Документы/café/日本/Ελλάδα.txt")
}

@Test func addedVariablesAreShownAndBound() throws {
    let d = try Devices()
    let out = try d.request(
        [SecretUse(variable: "TEST", name: "Test")], ["/bin/sh", "x.sh"], environment: ["PATH": "/tmp/p:/bin", "BASH_ENV": "/tmp/e v"])
    #expect(out.request.displayCommand == "BASH_ENV='/tmp/e v' PATH=/tmp/p:/bin /bin/sh x.sh")
    let seen = try IncomingRequest(
        out.sealed(from: d.mac, to: d.phone), id: out.request.id, inboxKey: d.inbox, macKey: d.mac.publicKey, channel: d.phone.channel)
    #expect(seen.request.environment == out.request.environment)
}

@Test func badVariablesAreRefused() throws {
    let secrets = [SecretUse(variable: "TOKEN", name: "One/key")]
    try SecretUse.check(["A": "1"], besides: secrets)
    for bad in [["TOKEN": "x"], ["A=B": "x"], ["": "x"], ["A": "x\0y"], ["A\u{202E}": "x"]] {
        #expect(throws: SealwaxError.self) { try SecretUse.check(bad, besides: secrets) }
    }
}

@Test func nothingInARequestCanHide() {
    for hidden in ["\u{3164}", "\u{2800}", "\u{034F}", "\u{FE0F}", "\u{A0}", "\u{3000}", "\u{202E}", "\u{200B}", "\u{E0041}"] {
        #expect(Visible.text("a" + hidden + "b").hasPrefix("a\\u{"))
        #expect(Visible.text("a" + hidden + "b", lines: true).hasPrefix("a\\u{"))
    }
    #expect(Visible.text("/a\n/b\tc") == "/a\\u{a}/b\\u{9}c")
    #expect(Visible.text("x" + String(repeating: " ", count: 3000) + "; evil", lines: true) == "x[3000 spaces]; evil")
    #expect(Visible.text("    if é 日本 'x'", lines: true) == "    if é 日本 'x'")
    #expect(Visible.argument("it's\u{A0}") == "'it'\\''s\\u{a0}'")
}

@Test func pairingCodesDifferForAnotherPhone() throws {
    let a = try Devices(), b = try Devices(), mac = a.mac.publicKey
    #expect(a.phone.confirmation(with: mac) == a.phone.confirmation(with: mac))
    #expect(a.phone.confirmation(with: mac).wholeMatch(of: /\d{3} \d{3}/) != nil)
    #expect(a.phone.confirmation(with: mac) != b.phone.confirmation(with: mac))
    #expect(a.phone.confirmation(with: mac) != a.phone.confirmation(with: b.mac.publicKey))
}

@Test func otherFormsOfASecretAreMasked() throws {
    let secret = "p@ss/w\u{f6}rd \"with\" 100% of the made-up characters, and long enough to be wrapped twice when encoded"
    func masked(_ text: String, _ stored: String) -> String {
        var masker = Masker(secrets: [Data(stored.utf8)])
        return String(decoding: masker.mask(Data(text.utf8)) + masker.finish(), as: UTF8.self)
    }
    let percent = secret.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        .replacing("%2D", with: "-").replacing("%2E", with: ".")
    #expect(masked("[\(secret)]", secret + "\n") == "[<secret>]")
    #expect(masked(percent, secret) == "<secret>")
    #expect(masked(Data((secret + "\n").utf8).base64EncodedString(), secret) == "<secret>")
    #expect(masked(String(decoding: try JSONEncoder().encode([secret]), as: UTF8.self), secret) == "[\"<secret>\"]")
    let wrapped = Data(secret.utf8).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
    let form = percent.replacing("%20", with: "+")
    #expect(masked(form, secret) == "<secret>")
    #expect(masked(percent.replacing(/%[0-9A-F]{2}/) { $0.output.lowercased() }, secret) == "<secret>")
    // Bytes that need `-` and `_` on every line.
    let bytes = String(repeating: "~~~???>>>", count: 16)
    let safe = Data(bytes.utf8).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        .replacing("+", with: "-").replacing("/", with: "_")
    #expect(masked(safe, bytes).split(separator: "\n").allSatisfy { $0 == "<secret>" })
    // The last line has only a few characters, too common to hide.
    #expect(masked(wrapped, secret).split(separator: "\n").dropLast() == ["<secret>", "<secret>"])
}

@Test func aSecretInsideLongerBase64IsMasked() {
    let secret = "made-up?secret>value~1"
    for before in ["", "u", "us", "user:", "user1:"] {
        for after in ["", "\n", "@h", "@host"] {
            let encoded = Data((before + secret + after).utf8).base64EncodedString()
            for text in [encoded, encoded.replacing("+", with: "-").replacing("/", with: "_")] {
                var masker = Masker(secrets: [Data(secret.utf8)])
                let output = String(decoding: masker.mask(Data(text.utf8)) + masker.finish(), as: UTF8.self)
                #expect(output.contains("<secret>"))
                // What stays is what surrounds the secret, and at most two characters at each end of it.
                #expect(output.replacing("<secret>", with: "").count <= (before + after).utf8.count * 4 / 3 + 6)
            }
        }
    }
}

@Test func everySecretIsMaskedEvenLineByLine() {
    let key = "-----BEGIN KEY-----\nabcdefghijkl\nmnopqrstuvwx\n-----END KEY-----"
    let secrets = [Data("alpha-secret".utf8), Data("alpha-secret-longer".utf8), Data(key.utf8)]
    let text = "alpha-secret alpha-secret-longer [mnopqrstuvwx] alpha-sec"
    for size in 1...text.utf8.count {
        var masker = Masker(secrets: secrets)
        var output = Data()
        var rest = Data(text.utf8)[...]
        while !rest.isEmpty { output += masker.mask(Data(rest.prefix(size))); rest = rest.dropFirst(size) }
        output += masker.finish()
        #expect(String(decoding: output, as: UTF8.self) == "<secret> <secret> [<secret>] alpha-sec")
    }
}

@Test func ordinaryOutputIsNotHeldBack() {
    var masker = Masker(secrets: [Data(repeating: 65, count: 4000)])
    #expect(masker.mask(Data("Uploading 10%".utf8)) == Data("Uploading 10%".utf8))
}

@Test func badSecretListsAreRefused() throws {
    func use(_ variable: String, _ name: String) -> SecretUse { .init(variable: variable, name: name) }
    try SecretUse.check([use("A", "One/key"), use("B", "Two/key")])
    let bad: [[SecretUse]] = [
        [], [use("A B", "One/key")],
        [use("A", "One/key"), use("A", "Two/key")],
    ]
    for list in bad { #expect(throws: SealwaxError.self) { try SecretUse.check(list) } }
}

#if os(macOS)
/// Apple's ssh-keygen must accept every signature, and none for other data. The loop covers numbers with leading zeros.
@Test func sshKeygenAcceptsOurSignatures() throws {
    let folder = URL.temporaryDirectory.appending(path: UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: folder) }
    let key = P256.Signing.PrivateKey()
    let signers = folder.appending(path: "signers"), signature = folder.appending(path: "sig")
    try Data("me@example.com \(SSHSignature.publicKeyLine(key.publicKey))\n".utf8).write(to: signers)
    func verifies(_ message: Data) throws -> Bool {
        let input = folder.appending(path: "input")
        try message.write(to: input)
        let process = Process()
        process.executableURL = URL(filePath: "/usr/bin/ssh-keygen")
        process.arguments = [
            "-Y", "verify", "-f", signers.path(percentEncoded: false), "-I", "me@example.com", "-n", "git", "-s",
            signature.path(percentEncoded: false),
        ]
        process.standardInput = try FileHandle(forReadingFrom: input)
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        return process.terminationStatus == 0
    }
    var short = 0
    for index in 0..<2000 {
        let message = Data("commit \(index)".utf8)
        var raw = Data()
        let text = try SSHSignature.make(message: message, namespace: "git", key: key.publicKey) {
            let made = try key.signature(for: $0)
            raw = made.rawRepresentation
            return made
        }
        let isShort = raw[0] == 0 || raw[32] == 0
        guard isShort || index < 5 else { continue }
        if isShort { short += 1 }
        try Data(text.utf8).write(to: signature)
        #expect(try verifies(message))
        #expect(try !verifies(message + Data([0])))
    }
    #expect(short > 0)
}
#endif

/// Shown notifications must be recognized, or they stay on the iPhone after an answer on the Mac.
@Test func answersOutlastAnICloudStall() async throws {
    var tries = 0
    let result = try await Mailbox.persist(pause: .milliseconds(1)) {
        tries += 1
        if tries < 6 { throw CKError(.networkFailure) }
        return "sent"
    }
    #expect(result == "sent" && tries == 6)
    await #expect(throws: SealwaxError.unreachable) {
        try await Mailbox.persist(for: .milliseconds(20), pause: .milliseconds(5)) { throw CKError(.networkUnavailable) }
    }
    tries = 0
    await #expect(throws: CKError.self) { try await Mailbox.persist { tries += 1; throw CKError(.serverRecordChanged) } }
    #expect(tries == 1)
}

@Test func notificationsNameTheirRequest() {
    let id = UUID()
    func push(_ name: String) -> [AnyHashable: Any] {
        ["ck": ["ce": 2, "cid": "iCloud.test", "nid": UUID().uuidString,
                "qry": ["dbs": 1, "fo": 1, "rid": name, "zid": "Mail", "zoid": "_defaultOwner__", "sid": "requests-2"]]]
    }
    #expect(Mailbox.subject(of: push("request-\(id)"))?.request == id)
    #expect(Mailbox.subject(of: push("request-\(id)"))?.handled == false)
    #expect(Mailbox.subject(of: push("handled-\(id)"))?.handled == true)
    #expect(Mailbox.subject(of: push("answer-\(id)")) == nil)
    #expect(Mailbox.subject(of: [Mailbox.shownRequestKey: id.uuidString])?.request == id)
    #expect(Mailbox.subject(of: [:]) == nil)
}

@Test func aSecretLeavesTheRoomOnlyIfAllowed() throws {
    var d = try Devices()
    #expect(throws: (any Error).self) { try d.request(room: nil) }
    #expect(try !d.request().request.isOutside)
    let id = try d.vault.secret(named: "Test").id
    let old = try d.vault.secret(named: "Test").header

    try d.vault.change(id, runsOutside: true, with: d.approval)
    let out = try d.request(room: nil)
    #expect(out.request.isOutside && out.request.reason.contains("outside the sealed room"))
    #expect(try out.secrets(from: d.receive(out).approve(with: d.approval), phone: d.phone, approvalKey: d.approval.publicKey) == made)
    // The iPhone goes by the header that its lock covers, whatever the Mac says.
    #expect(throws: (any Error).self) { try out.request.check([old]) }

    // Another change keeps it, and it can be taken back.
    try d.vault.change(id, name: "Test", with: d.approval)
    #expect(try d.vault.secret(named: "Test").header.runsOutside == true)
    try d.vault.change(id, runsOutside: false, with: d.approval)
    #expect(throws: (any Error).self) { try d.request(room: nil) }
}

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
    let mac = SoftKey(), inbox: SoftPair, approval: SoftPair
    var phone: PairedPhone {
        PairedPhone(
            name: "Test", inboxKey: inbox.p256.publicKey, approvalKey: approval.p256.publicKey,
            mlkemKey: inbox.mlkem.publicKey)
    }

    init() {
        let mlkem = try! MLKEM768.PrivateKey()
        inbox = SoftPair(p256: SoftKey(), mlkem: mlkem)
        approval = SoftPair(p256: SoftKey(), mlkem: mlkem)
    }

    func ask(_ name: String = "DUMMY", now: Date = .now) throws -> (OutgoingRequest<SoftKey, MLKEM768.PrivateKey>, IncomingRequest) {
        let item = try VaultItem(name: name, secret: Data("made-up value".utf8), approvalKey: approval.publicKey)
        let out = try OutgoingRequest(
            item: item, secrets: [SecretUse(variable: "TEST", reference: "op://Sealwax/Test/password")], command: ["/bin/echo", "hi"], directory: "/tmp", macName: "Mac", lifetime: 3600,
            replyKey: .make(), now: now)
        let box = try out.sealed(from: mac, to: phone)
        return (out, try IncomingRequest(box, id: out.request.id, inboxKey: inbox, macKey: mac.publicKey))
    }
}

@Test func approvalUnlocksTheSecret() throws {
    let d = Devices()
    let (out, incoming) = try d.ask()
    #expect(try out.secret(from: incoming.approve(with: d.approval), phone: d.phone) == Data("made-up value".utf8))
}

@Test func denialReleasesNothing() throws {
    let d = Devices()
    let (out, incoming) = try d.ask()
    #expect(throws: SealwaxError.denied) { try out.secret(from: incoming.deny(with: d.inbox), phone: d.phone) }
}

@Test func anAnswerWorksForItsOwnRequestOnly() throws {
    let d = Devices()
    let (_, first) = try d.ask()
    let (second, _) = try d.ask()
    let answer = try first.approve(with: d.approval)
    #expect(throws: (any Error).self) { try second.secret(from: answer, phone: d.phone) }
}

/// Breaking one of the two algorithms must not be enough.
@Test func bothKeysAreNeededToOpenABox() throws {
    let key = SoftPair.make(), sender = SoftKey(), data = Data("made-up value".utf8), context = Data("c".utf8)
    let onlyP256 = SoftPair(p256: key.p256, mlkem: try MLKEM768.PrivateKey())
    let onlyMLKEM = SoftPair(p256: SoftKey(), mlkem: key.mlkem)
    let plain = try Sealing.seal(data, to: key.publicKey, for: .item, context: context)
    let signed = try Sealing.seal(data, to: key.publicKey, from: sender, for: .request, context: context)
    #expect(try Sealing.open(plain, with: key, for: .item, context: context) == data)
    #expect(try Sealing.open(signed, with: key, from: sender.publicKey, for: .request, context: context) == data)
    for half in [onlyP256, onlyMLKEM] {
        #expect(throws: (any Error).self) { try Sealing.open(plain, with: half, for: .item, context: context) }
        #expect(throws: (any Error).self) {
            try Sealing.open(signed, with: half, from: sender.publicKey, for: .request, context: context)
        }
    }
    var stripped = signed
    stripped.mlkemCiphertext = nil
    #expect(throws: SealwaxError.protocolError) {
        try Sealing.open(stripped, with: key, from: sender.publicKey, for: .request, context: context)
    }
}

@Test func onlyTheApprovalKeyApproves() throws {
    let d = Devices()
    let (_, incoming) = try d.ask()
    #expect(throws: (any Error).self) { try incoming.approve(with: d.inbox) }
    #expect(throws: (any Error).self) { try incoming.approve(with: .make()) }
}

@Test func aRequestFromAnotherMacIsRefused() throws {
    let d = Devices()
    let (out, _) = try d.ask()
    let forged = try out.sealed(from: SoftKey(), to: d.phone)
    #expect(throws: (any Error).self) {
        try IncomingRequest(forged, id: out.request.id, inboxKey: d.inbox, macKey: d.mac.publicKey)
    }
}

/// A valuable secret can't be requested under a harmless name.
@Test func aRelabelledSecretDoesNotOpen() throws {
    let d = Devices()
    var item = try VaultItem(name: "RELEASE_KEY", secret: Data("made-up value".utf8), approvalKey: d.approval.publicKey)
    item.name = "HARMLESS"
    let out = try OutgoingRequest(
        item: item, secrets: [SecretUse(variable: "TEST", reference: "op://Sealwax/Test/password")], command: ["/bin/echo"], directory: "/", macName: "Mac", lifetime: 60, replyKey: .make())
    let incoming = try IncomingRequest(
        out.sealed(from: d.mac, to: d.phone), id: out.request.id, inboxKey: d.inbox, macKey: d.mac.publicKey)
    #expect(throws: (any Error).self) { try incoming.approve(with: d.approval) }
}

@Test func expiredRequestsAreRefusedOnBothSides() throws {
    let d = Devices()
    let (out, incoming) = try d.ask()
    let late = Date.now + 3601
    #expect(throws: SealwaxError.expired) { try incoming.approve(with: d.approval, now: late) }
    let answer = try incoming.approve(with: d.approval)
    #expect(throws: SealwaxError.expired) { try out.secret(from: answer, phone: d.phone, now: late) }
}

@Test func pairingNeedsTheCodeOnTheScreen() throws {
    let d = Devices()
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
    let d = Devices()
    let item = try VaultItem(name: "A", secret: Data([1]), approvalKey: d.approval.publicKey)
    let out = try OutgoingRequest(
        item: item, secrets: [SecretUse(variable: "TEST", reference: "op://Sealwax/Test/password")], command: ["/bin/sh", "-c", "a\nb\tc\rd\u{202E}e"], directory: "/", macName: "Mac", lifetime: 60,
        replyKey: .make())
    #expect(out.request.displayCommand == "/bin/sh -c 'a\nb\tc\\u{d}d\\u{202e}e'")
}

@Test func touchIDUnlocksTheSecretWithoutThePhone() throws {
    let d = Devices(), touch = SoftPair.make()
    let secret = Data("made-up value".utf8)
    func ask(_ mac: HybridPublicKey?) throws -> OutgoingRequest<SoftKey, MLKEM768.PrivateKey> {
        try OutgoingRequest(
            item: VaultItem(name: "A", secret: secret, approvalKey: d.approval.publicKey, macApprovalKey: mac),
            secrets: [SecretUse(variable: "TEST", reference: "op://Sealwax/Test/password")], command: ["/bin/echo"], directory: "/",
            macName: "Mac", lifetime: 60, replyKey: .make())
    }
    let out = try ask(touch.publicKey)
    #expect(try out.secret(approvedWith: touch) == secret)
    #expect(throws: (any Error).self) { try out.secret(approvedWith: SoftPair.make()) }
    #expect(throws: SealwaxError.expired) { try out.secret(approvedWith: touch, now: .now + 61) }
    #expect(throws: SealwaxError.noTouchID) { try ask(nil).secret(approvedWith: touch) }
}

@Test func aChangedScriptIsNoticed() throws {
    let folder = URL.temporaryDirectory.appending(path: UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: folder) }
    let script = folder.appending(path: "release.sh")
    try Data("echo good".utf8).write(to: script)
    let files = try FileFingerprint.of(
        ["/bin/sh", "release.sh", "--flag", "missing.txt", "."], directory: folder.path(percentEncoded: false))
    #expect(files.map { URL(filePath: $0.path).lastPathComponent } == ["sh", "release.sh"])
    for file in files { try file.check() }
    try Data("echo evil".utf8).write(to: script)
    #expect(throws: SealwaxError.fileChanged(files[1].path)) { try files[1].check() }
    try FileManager.default.removeItem(at: script)
    #expect(throws: SealwaxError.fileChanged(files[1].path)) { try files[1].check() }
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
    func use(_ variable: String, _ reference: String) -> SecretUse { .init(variable: variable, reference: reference) }
    try SecretUse.check([use("A", "op://Sealwax/One/key"), use("B", "op://Sealwax/Two/key")])
    let bad: [[SecretUse]] = [
        [], [use("A", "op://Private/One/key")], [use("A B", "op://Sealwax/One/key")],
        [use("A", "op://Sealwax/One/key"), use("A", "op://Sealwax/Two/key")], [use("A", "op://Sealwax/One\u{202E}/key")],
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

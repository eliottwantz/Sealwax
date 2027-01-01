#if os(macOS)
import CryptoKit
import Foundation
import Testing
@testable import SealwaxKit

/// A folder that is gone after the test.
private final class SigningFolder {
    let url = URL.temporaryDirectory.appending(path: UUID().uuidString)
    init() throws { try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true) }
    deinit { try? FileManager.default.removeItem(at: url) }
    func path(_ name: String) -> String { url.appending(path: name).path(percentEncoded: false) }
    func write(_ text: String, _ name: String) throws -> String {
        try Data(text.utf8).write(to: url.appending(path: name))
        return path(name)
    }
}

private func run(_ command: [String], input: Data? = nil) throws -> Int32 {
    try Runner.run(command, directory: "/tmp", environment: Runner.baseEnvironment, input: input, output: { _ in }, errorOutput: { _ in })
}

@Test func aFileIsSignedAsItWasRead() throws {
    let folder = try SigningFolder(), key = Curve25519.Signing.PrivateKey()
    let path = try folder.write("first", "a.dmg")
    let job = try SigningJob(paths: [path], input: nil, format: .base64)
    _ = try folder.write("other", "a.dmg")
    let text = String(decoding: try job.sign(with: key.rawRepresentation), as: UTF8.self)
    let signature = try #require(Data(base64Encoded: text.trimmingCharacters(in: .newlines)))
    #expect(key.publicKey.isValidSignature(signature, for: Data("first".utf8)))
    #expect(!key.publicKey.isValidSignature(signature, for: Data("other".utf8)))
    #expect(job.request.files[0].name == "a.dmg" && job.request.files[0].size == 5)
    #expect(job.request.files[0].fingerprint.hasPrefix("a7937b64 b8caa58f"))
}

@Test func aLinkShowsTheRealFile() throws {
    let folder = try SigningFolder()
    _ = try folder.write("x", "evil.dmg")
    try FileManager.default.createSymbolicLink(atPath: folder.path("nice.dmg"), withDestinationPath: folder.path("evil.dmg"))
    #expect(try SigningJob(paths: [folder.path("nice.dmg")], input: nil, format: .hex).request.files[0].name == "evil.dmg")
}

@Test func severalFilesGetALineEach() throws {
    let folder = try SigningFolder(), key = Curve25519.Signing.PrivateKey()
    let paths = [try folder.write("1", "a b"), try folder.write("2", "c")]
    let lines = String(decoding: try SigningJob(paths: paths, input: nil, format: .hex).sign(with: key.rawRepresentation), as: UTF8.self)
        .split(separator: "\n")
    #expect(lines.count == 2)
    for (line, content) in zip(lines, ["1", "2"]) {
        #expect(key.publicKey.isValidSignature(try #require(Data(hex: String(line.prefix(128)))), for: Data(content.utf8)))
    }
    #expect(lines[0].hasSuffix("  " + (try SigningJob(paths: [paths[0]], input: nil, format: .hex).request.files[0].path!)))
}

@Test(.timeLimit(.minutes(1))) func whatIsNoFileIsRefused() throws {
    let folder = try SigningFolder()
    #expect(mkfifo(folder.path("pipe"), 0o600) == 0)
    for path in [folder.path("pipe"), folder.path("none"), folder.url.path(percentEncoded: false), "/dev/zero"] {
        #expect(throws: (any Error).self) { try SigningJob(paths: [path], input: nil, format: .base64) }
    }
    #expect(throws: (any Error).self) { try SigningJob(paths: [], input: nil, format: .base64) }
    #expect(throws: (any Error).self) { try SigningJob(paths: [], input: Data(), format: .base64) }
    let two = [try folder.write("1", "a"), try folder.write("2", "b")]
    #expect(throws: (any Error).self) { try SigningJob(paths: two, input: nil, format: .ssh) }
}

@Test func otherToolsAcceptTheSignatures() throws {
    let folder = try SigningFolder(), key = Curve25519.Signing.PrivateKey()
    let path = try folder.write("release", "app.tar.gz")
    try SigningJob(paths: [path], input: nil, format: .ssh).sign(with: key.rawRepresentation).write(to: folder.url.appending(path: "sig"))
    let signers = try folder.write("me@example.com \(SSHSignature.publicKeyLine(key.publicKey))\n", "signers")
    let verify = ["/usr/bin/ssh-keygen", "-Y", "verify", "-f", signers, "-I", "me@example.com", "-n", "file", "-s", folder.path("sig")]
    #expect(try run(verify, input: Data("release".utf8)) == 0)
    #expect(try run(verify, input: Data("changed".utf8)) != 0)

    let input = Data("eyJhIjoxfQ.eyJiIjoyfQ".utf8)
    let job = try SigningJob(paths: [], input: input, format: .raw)
    #expect(job.request.files[0].text == "eyJhIjoxfQ.eyJiIjoyfQ")
    #expect(key.publicKey.isValidSignature(try job.sign(with: key.rawRepresentation), for: input))
}

/// The iPhone checks it too, in case the Mac app is wrong.
@Test func aSigningKeyOnlySigns() throws {
    let d = try Devices()
    var vault = d.vault
    try vault.createSigningKey(name: "Update key")
    let signing = try SigningJob(paths: [], input: Data("x".utf8), format: .base64).request
    func request(_ name: String, _ command: [String], _ signing: SigningRequest?) throws -> OutgoingRequest<P256.KeyAgreement.PrivateKey, MLKEM768.PrivateKey> {
        try OutgoingRequest(
            vault: vault, secrets: [SecretUse(variable: signing == nil ? "A" : nil, name: name)], command: command, directory: "/tmp",
            signing: signing, macName: "Mac", lifetime: 60, replyKey: .init(p256: .init(), mlkem: .init()))
    }
    #expect(throws: (any Error).self) { try request("Update key", ["/bin/sh"], nil) }
    #expect(throws: (any Error).self) { try request("Test", [], signing) }
    #expect(throws: (any Error).self) { try request("Update key", ["/bin/sh"], signing) }
    let good = try request("Update key", [], signing)
    #expect(good.request.reason == "sign standard input with Update key")
    #expect(good.request.displayCommand == "sealwax sign 'Update key' -")
    let seen = try IncomingRequest(good.sealed(from: d.mac, to: d.phone), id: good.request.id, inboxKey: d.inbox, macKey: d.mac.publicKey, channel: d.phone.channel)
    #expect(seen.request.signing == signing)
}
#endif

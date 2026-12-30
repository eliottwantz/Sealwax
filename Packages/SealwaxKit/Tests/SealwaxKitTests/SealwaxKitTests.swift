import CryptoKit
import Foundation
import Testing
@testable import SealwaxKit

typealias SoftKey = P256.KeyAgreement.PrivateKey

struct Devices {
    let mac = SoftKey(), inbox = SoftKey(), approval = SoftKey()
    var phone: PairedPhone { PairedPhone(name: "Test", inboxKey: inbox.publicKey, approvalKey: approval.publicKey) }

    func ask(_ name: String = "DUMMY", now: Date = .now) throws -> (OutgoingRequest<SoftKey>, IncomingRequest) {
        let item = try VaultItem(name: name, secret: Data("made-up value".utf8), approvalKey: approval.publicKey)
        let out = try OutgoingRequest(
            item: item, reference: "op://Sealwax/Test/password", variable: "TEST", command: ["/bin/echo", "hi"], directory: "/tmp", macName: "Mac", lifetime: 3600,
            replyKey: SoftKey(), now: now)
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

@Test func onlyTheApprovalKeyApproves() throws {
    let d = Devices()
    let (_, incoming) = try d.ask()
    #expect(throws: (any Error).self) { try incoming.approve(with: d.inbox) }
    #expect(throws: (any Error).self) { try incoming.approve(with: SoftKey()) }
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
        item: item, reference: "op://Sealwax/Test/password", variable: "TEST", command: ["/bin/echo"], directory: "/", macName: "Mac", lifetime: 60, replyKey: SoftKey())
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
        var masker = Masker(secret: secret)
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
        item: item, reference: "op://Sealwax/Test/password", variable: "TEST", command: ["/bin/sh", "-c", "a\nb\u{202E}c"], directory: "/", macName: "Mac", lifetime: 60,
        replyKey: SoftKey())
    #expect(out.request.displayCommand == #"/bin/sh -c 'a\u{a}b\u{202e}c'"#)
}

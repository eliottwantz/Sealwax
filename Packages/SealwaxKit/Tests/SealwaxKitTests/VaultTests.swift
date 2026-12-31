import CryptoKit
import Foundation
import Testing
@testable import SealwaxKit

private struct Setup {
    let mac = SoftPair.make(), phone = SoftPair.make(), recovery = RecoveryKey()
    var vault: Vault
    let made = Data("made-up value".utf8)

    init() throws {
        vault = Vault(recovery: try recovery.pair.publicKey)
        vault.mac = mac.publicKey
        vault.phone = phone.publicKey
    }

    func read(_ name: String, _ pair: SoftPair, in vault: Vault? = nil) throws -> Data {
        let secret = try (vault ?? self.vault).secret(named: name)
        return try secret.open(key: secret.key(with: pair))
    }
}

@Test func eachDeviceAndTheRecoveryKeyOpenASecret() throws {
    var s = try Setup()
    try s.vault.add(name: "One", kind: .value, secret: s.made)
    for pair in [s.mac, s.phone, try s.recovery.pair] { #expect(try s.read("One", pair) == s.made) }
    #expect(throws: (any Error).self) { try s.read("One", .make()) }
}

@Test func oneKeyOpensOneSecretOnly() throws {
    var s = try Setup()
    try s.vault.add(name: "One", kind: .value, secret: s.made)
    try s.vault.add(name: "Two", kind: .value, secret: s.made)
    let one = try s.vault.secret(named: "One"), two = try s.vault.secret(named: "Two")
    #expect(throws: (any Error).self) { try two.open(key: one.key(with: s.mac)) }
}

/// A lock or contents can't be moved under another name.
@Test func aChangedHeaderOpensNothing() throws {
    var s = try Setup()
    try s.vault.add(name: "One", kind: .value, secret: s.made)
    let secret = try s.vault.secret(named: "One")
    var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(secret)) as! [String: Any]
    var header = secret.header
    header.name = "Harmless"
    json["headerBytes"] = try JSONEncoder().encode(header).base64EncodedString()
    let forged = try JSONDecoder().decode(VaultSecret.self, from: JSONSerialization.data(withJSONObject: json))
    #expect(forged.header.name == "Harmless")
    #expect(throws: (any Error).self) { try forged.key(with: s.mac) }
    #expect(throws: (any Error).self) { try forged.open(key: secret.key(with: s.mac)) }
}

@Test func namesAreCheckedAndUnique() throws {
    var s = try Setup()
    try s.vault.add(name: " One ", kind: .value, secret: s.made)
    for name in ["One", "one", "", "a\nb", "a\u{202E}b", String(repeating: "x", count: 101)] {
        #expect(throws: SealwaxError.self) { try s.vault.add(name: name, kind: .value, secret: s.made) }
    }
    #expect(throws: SealwaxError.self) { try s.vault.add(name: "Empty", kind: .value, secret: Data()) }
    #expect(throws: SealwaxError.noSuchSecret("Two")) { try s.vault.secret(named: "Two") }
}

@Test func signingKeysAreReadInEveryForm() throws {
    var s = try Setup()
    let key = Curve25519.Signing.PrivateKey(), raw = key.rawRepresentation
    let hex = raw.map { String(format: "%02x", $0) }.joined()
    for (i, form) in [raw, Data((hex + "\n").utf8), Data(raw.base64EncodedString().utf8)].enumerated() {
        try s.vault.add(name: "Key \(i)", kind: .signingKey, secret: form)
        #expect(try s.read("Key \(i)", s.phone) == raw)
        #expect(try s.vault.secret(named: "Key \(i)").header.publicKey == key.publicKey.rawRepresentation)
    }
    #expect(throws: SealwaxError.self) { try s.vault.add(name: "Bad", kind: .signingKey, secret: s.made) }
    try s.vault.createSigningKey(name: "New")
    #expect(try s.read("New", s.mac).count == 32)
}

@Test func changesNeedAKeyThatOpensTheSecret() throws {
    var s = try Setup()
    let id = try s.vault.add(name: "One", kind: .value, secret: s.made)
    #expect(throws: (any Error).self) { try s.vault.change(id, name: "Two", with: SoftPair.make()) }
    #expect(throws: (any Error).self) { try s.vault.delete(id, with: SoftPair.make()) }
    try s.vault.change(id, name: "Two", with: s.mac)
    #expect(try s.read("Two", s.phone) == s.made)
    try s.vault.change(id, secret: Data("new".utf8), with: s.phone)
    #expect(try s.read("Two", s.mac) == Data("new".utf8))
    #expect(try s.vault.secret(named: "Two").header.revision == 3)
    try s.vault.delete(id, with: s.mac)
    #expect(s.vault.secrets.isEmpty)
}

@Test func aNewPhoneCanOpenEverythingAndTheOldOneNothingNew() throws {
    var s = try Setup()
    try s.vault.add(name: "One", kind: .value, secret: s.made)
    let new = SoftPair.make()
    s.vault.phone = new.publicKey
    #expect(s.vault.missingLocks(openedBy: s.mac.publicKey).count == 1)
    #expect(s.vault.missingLocks(openedBy: new.publicKey).isEmpty)
    #expect(throws: SealwaxError.notLockedForThisDevice("One")) { try s.read("One", new) }
    try s.vault.relock(with: s.mac)
    #expect(s.vault.missingLocks(openedBy: s.mac.publicKey).isEmpty)
    for pair in [s.mac, new, try s.recovery.pair] { #expect(try s.read("One", pair) == s.made) }
    #expect(throws: (any Error).self) { try s.read("One", s.phone) }
}

@Test func bothDevicesAgreeWhateverTheOrder() throws {
    var s = try Setup()
    let id = try s.vault.add(name: "One", kind: .value, secret: s.made)
    let old = s.vault
    var a = old, b = old
    try a.change(id, secret: Data("from the Mac".utf8), with: s.mac)
    try b.change(id, secret: Data("from the iPhone".utf8), with: s.phone)
    try b.add(name: "Two", kind: .value, secret: s.made)
    let (fromA, fromB) = (a.records, b.records)
    a.merge(fromB); b.merge(fromA)
    #expect(a == b)
    // An old copy never wins.
    var c = a
    c.merge(old.records)
    #expect(c == a)
    // A deletion reaches the other device, and an old copy doesn't bring the secret back.
    try a.delete(id, with: s.mac)
    b.merge(a.records); b.merge(old.records)
    #expect(b.secrets.map(\.header.name) == ["Two"])
    // New locks travel too.
    a.phone = SoftPair.make().publicKey
    try a.relock(with: s.mac)
    b.merge(a.records)
    #expect(b.records.sorted { $0.id.uuidString < $1.id.uuidString } == a.records.sorted { $0.id.uuidString < $1.id.uuidString })
}

@Test func iCloudSeesNothingAndCantChangeAnything() throws {
    var s = try Setup()
    try s.vault.add(name: "Recognizable", kind: .value, secret: s.made)
    try s.vault.add(name: "Other", kind: .value, secret: s.made)
    let one = try s.vault.secret(named: "Recognizable"), other = try s.vault.secret(named: "Other")
    var data = try s.vault.sealedForCloud(one)
    #expect(!String(decoding: data, as: UTF8.self).contains("Recognizable"))
    #expect(try s.vault.openFromCloud(data, id: one.id) == one)
    #expect(throws: (any Error).self) { try s.vault.openFromCloud(data, id: other.id) }
    data[data.count / 2] ^= 1
    #expect(throws: (any Error).self) { try s.vault.openFromCloud(data, id: one.id) }
    let before = s.vault
    s.vault.changeCloudKey()
    #expect(throws: (any Error).self) { try s.vault.openFromCloud(before.sealedForCloud(one), id: one.id) }
    #expect(s.vault.id != before.id)
}

@Test func theRecoveryKeyBringsEverythingBack() throws {
    var s = try Setup()
    try s.vault.add(name: "One", kind: .value, secret: s.made)
    let cloud = try s.vault.records.map { ($0.id, try s.vault.sealedForCloud($0)) }, box = try s.vault.sealedCloudKey()
    // Written down by hand, with the usual mistakes.
    let text = s.recovery.groups.joined(separator: " ").lowercased().replacingOccurrences(of: "0", with: "o")
    let key = try RecoveryKey(text: text).pair
    var new = try Vault.recovered(box, with: key)
    new.merge(try cloud.map { try new.openFromCloud($0.1, id: $0.0) })
    let mac = SoftPair.make()
    new.mac = mac.publicKey
    try new.relock(with: key)
    #expect(try s.read("One", mac, in: new) == s.made)
    #expect(throws: (any Error).self) { try Vault.recovered(box, with: RecoveryKey().pair) }
}

@Test func aMistypedRecoveryKeyIsNoticed() throws {
    let key = RecoveryKey(), groups = key.groups
    #expect(groups.count == 14 && groups.allSatisfy { $0.count == 4 })
    #expect(try RecoveryKey(text: groups.joined()).groups == groups)
    var letters = Array(groups.joined())
    letters[20] = letters[20] == "7" ? "8" : "7"
    for text in [String(letters), groups.dropLast().joined(), "", "U" + groups.joined().dropFirst(), groups.joined() + "0"] {
        #expect(throws: SealwaxError.badRecoveryKey) { try RecoveryKey(text: text) }
    }
}

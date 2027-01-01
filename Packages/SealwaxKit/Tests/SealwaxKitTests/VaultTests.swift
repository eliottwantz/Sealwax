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
        vault.setKey(mac.publicKey, of: .mac)
        vault.setKey(phone.publicKey, of: .phone)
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
    s.vault.setKey(new.publicKey, of: .phone)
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
    #expect(Set(a.records.map(\.id)) == Set(b.records.map(\.id)) && a.records.allSatisfy(b.records.contains))
    // An old copy never wins.
    var c = a
    c.merge(old.records)
    #expect(c == a)
    // A deletion reaches the other device, and an old copy doesn't bring the secret back.
    try a.delete(id, with: s.mac)
    b.merge(a.records); b.merge(old.records)
    #expect(b.secrets.map(\.header.name) == ["Two"])
    // New locks travel too.
    a.setKey(SoftPair.make().publicKey, of: .phone)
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
    new.setKey(mac.publicKey, of: .mac)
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

/// Someone who can write as the other device still gets nothing without an approval here.
@Test func aKeyFromICloudWaitsForAnApproval() throws {
    var s = try Setup()
    try s.vault.add(name: "One", kind: .value, secret: s.made)
    let new = SoftPair.make()
    s.vault.offer(Member(key: new.publicKey, revision: 2), of: .phone)
    #expect(s.vault.key(of: .phone) == s.phone.publicKey)
    try s.vault.add(name: "Two", kind: .value, secret: s.made)
    for name in ["One", "Two"] { #expect(throws: (any Error).self) { try s.read(name, new) } }
    #expect(s.vault.canUnlockMore(with: .mac) && !s.vault.canUnlockMore(with: .phone))
    // An old or unchanged key asks for nothing.
    var other = try Setup().vault
    other.offer(Member(key: new.publicKey, revision: 1), of: .phone)
    #expect(!other.canUnlockMore(with: .mac))
    try s.vault.relock(with: s.mac)
    #expect(!s.vault.canUnlockMore(with: .mac))
    for name in ["One", "Two"] { #expect(try s.read(name, new) == s.made) }
}

@Test func aVaultTravelsOnlyToThePairedDevice() throws {
    let d = try Devices(), s = try Setup(), mlkem = try MLKEM768.PrivateKey(), offer = PairingOffer(macKey: d.mac.publicKey)
    let box = try Welcome(vault: s.vault, mlkemKey: mlkem.publicKey).sealed(for: offer, from: d.mac, to: d.phone)
    #expect(try Welcome.open(box, offer: offer, inboxKey: d.inbox, channel: d.phone.channel).vault?.id == s.vault.id)
    #expect(throws: (any Error).self) { try Welcome.open(box, offer: PairingOffer(macKey: d.mac.publicKey), inboxKey: d.inbox, channel: d.phone.channel) }
    // From another Mac.
    let forged = try Welcome(vault: s.vault, mlkemKey: mlkem.publicKey).sealed(for: offer, from: SoftKey(), to: d.phone)
    #expect(throws: (any Error).self) { try Welcome.open(forged, offer: offer, inboxKey: d.inbox, channel: d.phone.channel) }
    // The other way.
    let grant = try Welcome.open(box, offer: offer, inboxKey: d.inbox, channel: d.phone.channel).grant(s.vault, for: offer, from: d.inbox, channel: d.phone.channel)
    let macPair = SoftPair(p256: d.mac, mlkem: mlkem)
    #expect(try Welcome.openGrant(grant, offer: offer, macKey: macPair, phone: d.phone).id == s.vault.id)
    #expect(throws: (any Error).self) { try Welcome.openGrant(grant, offer: offer, macKey: macPair, phone: try Devices().phone) }
}

@Test func anApprovalReleasesOnlyTheSecretsOfTheRequest() throws {
    var d = try Devices()
    d.vault.add2(["One", "Two", "Three"])
    let out = try d.request([SecretUse(variable: "A", name: "One"), SecretUse(variable: "B", name: "Two"), SecretUse(variable: "C", name: "One")])
    #expect(out.request.keys.count == 2)
    let incoming = try d.receive(out)
    let got = try out.secrets(from: incoming.approve(with: d.approval), phone: d.phone, approvalKey: d.approval.publicKey)
    #expect(got == ["One": Data("value of One".utf8), "Two": Data("value of Two".utf8)])
    #expect(throws: SealwaxError.noSuchSecret("Four")) { try d.request([SecretUse(variable: "A", name: "Four")]) }
}

/// Even a changed Mac app can't get a secret that isn't on the iPhone's screen.
@Test func theIPhoneRefusesKeysThatItDoesntShow() throws {
    var d = try Devices()
    d.vault.add2(["Harmless", "Valuable"])
    let out = try d.request([SecretUse(variable: "A", name: "Harmless"), SecretUse(variable: "B", name: "Valuable")])
    var request = out.request
    request.secrets.removeLast()
    let box = try Sealing.seal(JSONEncoder().encode(request), to: d.inbox.publicKey, from: d.mac, channel: d.phone.channel, for: .request, context: Data(request.id.uuidString.utf8))
    #expect(throws: SealwaxError.protocolError) { try IncomingRequest(box, id: request.id, inboxKey: d.inbox, macKey: d.mac.publicKey, channel: d.phone.channel) }
    // Renamed to hide it: the lock doesn't open.
    request = out.request
    var header = try JSONDecoder().decode(SecretHeader.self, from: request.keys[1].header)
    header.name = "Other"
    request.keys[1].header = try JSONEncoder().encode(header)
    request.secrets[1].name = "Other"
    let renamed = try Sealing.seal(JSONEncoder().encode(request), to: d.inbox.publicKey, from: d.mac, channel: d.phone.channel, for: .request, context: Data(request.id.uuidString.utf8))
    let incoming = try IncomingRequest(renamed, id: request.id, inboxKey: d.inbox, macKey: d.mac.publicKey, channel: d.phone.channel)
    #expect(throws: (any Error).self) { try incoming.approve(with: d.approval) }
}

@Test func theIPhoneRefusesAnOldVersionOfASecret() throws {
    var d = try Devices()
    d.vault.add2(["One"])
    let incoming = try d.receive(d.request([SecretUse(variable: "A", name: "One")]))
    try incoming.check(against: d.vault)
    try d.vault.change(d.vault.secret(named: "One").id, secret: Data("new".utf8), with: d.approval)
    #expect(throws: SealwaxError.oldSecret("One")) { try incoming.check(against: d.vault) }
}

extension Vault {
    fileprivate mutating func add2(_ names: [String]) {
        for name in names { try! add(name: name, kind: .value, secret: Data("value of \(name)".utf8)) }
    }
}

@Test func aCopiedRecoveryKeyReadsBack() throws {
    for _ in 0..<200 {
        let key = RecoveryKey()
        for joint in ["\n", " ", ""] {
            let text = key.numberedText.replacingOccurrences(of: "\n", with: joint)
            #expect(try RecoveryKey(text: text).groups == key.groups)
        }
    }
}

@MainActor @Test(.timeLimit(.minutes(1))) func manyAtOnceTakeTurns() async {
    let turns = Turns()
    var active = 0, most = 0, done = 0
    let all = (0..<50).map { number in
        Task {
            try await turns.run {
                active += 1
                most = max(most, active)
                defer { (active, done) = (active - 1, done + 1) }
                await Task.yield()
                if number % 3 == 0 { throw SealwaxError.unreachable }
            }
        }
    }
    for task in all { _ = try? await task.value }
    #expect((most, done) == (1, 50))
}

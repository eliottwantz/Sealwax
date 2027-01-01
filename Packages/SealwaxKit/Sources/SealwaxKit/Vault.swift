import CryptoKit
import Foundation

public enum SecretKind: String, Codable, Sendable, CaseIterable {
    /// A password, token or anything else that a tool needs itself.
    case value
    /// An Ed25519 private key.
    case signingKey
}

/// What the vault tells about a secret without an approval. It can't be changed without one, because every lock covers it.
public struct SecretHeader: Codable, Sendable, Equatable {
    public var id: UUID
    public var name: String
    public var kind: SecretKind
    /// Of a signing key.
    public var publicKey: Data?
    /// Whether a command outside the sealed room may get it. Nil means no.
    public var runsOutside: Bool?
    /// Goes up with every change, so that an old copy never replaces a newer one.
    public var revision: Int
    public var changedAt: Date
    /// Stays behind when a secret is deleted, so that the other device deletes it too.
    public var isDeleted = false
}

/// One secret, encrypted with a key of its own. That key is locked for each device and for the recovery key.
public struct VaultSecret: Codable, Sendable, Identifiable, Equatable {
    struct Lock: Codable, Sendable, Equatable {
        /// Names the key that opens it.
        var recipient: Data
        var box: Sealed
    }

    public let header: SecretHeader
    /// Exactly as it was locked.
    let headerBytes: Data
    let value: Data
    private(set) var locks: [Lock]
    /// Goes up when the locks change and the secret doesn't.
    private(set) var locksRevision = 1
    public var id: UUID { header.id }

    private enum CodingKeys: CodingKey { case headerBytes, value, locks, locksRevision }

    public init(from decoder: any Decoder) throws {
        let box = try decoder.container(keyedBy: CodingKeys.self)
        headerBytes = try box.decode(Data.self, forKey: .headerBytes)
        header = try JSONDecoder().decode(SecretHeader.self, from: headerBytes)
        value = try box.decode(Data.self, forKey: .value)
        locks = try box.decode([Lock].self, forKey: .locks)
        locksRevision = try box.decode(Int.self, forKey: .locksRevision)
    }

    init(_ header: SecretHeader, secret: Data, for recipients: [HybridPublicKey]) throws {
        self.header = header
        headerBytes = try JSONEncoder().encode(header)
        guard !header.isDeleted else { (value, locks) = (Data(), []); return }
        let key = SymmetricKey(size: .bits256)
        value = try AES.GCM.seal(secret, using: key, authenticating: headerBytes).combined!
        locks = try Self.lock(key.withUnsafeBytes { Data($0) }, headerBytes, for: recipients)
    }

    private static func lock(_ key: Data, _ headerBytes: Data, for recipients: [HybridPublicKey]) throws -> [Lock] {
        try recipients.map {
            Lock(recipient: $0.id, box: try Sealing.seal(key, to: $0, for: .item, context: Data(SHA256.hash(data: headerBytes))))
        }
    }

    func isLocked(for recipient: HybridPublicKey) -> Bool { locks.contains { $0.recipient == recipient.id } }

    func lock(for recipient: HybridPublicKey) -> Sealed? { locks.first { $0.recipient == recipient.id }?.box }

    /// The key of this secret alone. `device` must already be unlocked with Face ID or Touch ID.
    func key<P, M>(with device: HybridKey<P, M>) throws -> Data {
        guard let box = lock(for: device.publicKey) else { throw SealwaxError.notLockedForThisDevice(header.name) }
        return try Self.openLock(box, headerBytes, with: device)
    }

    static func openLock<P, M>(_ box: Sealed, _ headerBytes: Data, with device: HybridKey<P, M>) throws -> Data {
        try Sealing.open(box, with: device, for: .item, context: Data(SHA256.hash(data: headerBytes)))
    }

    func open(key: Data) throws -> Data {
        try AES.GCM.open(.init(combined: value), using: SymmetricKey(data: key), authenticating: headerBytes)
    }

    /// The same secret, locked for these recipients and no others.
    func relocked<P, M>(with device: HybridKey<P, M>, for recipients: [HybridPublicKey]) throws -> VaultSecret {
        guard !header.isDeleted else { return self }
        var copy = self
        copy.locks = try Self.lock(key(with: device), headerBytes, for: recipients)
        copy.locksRevision += 1
        return copy
    }

    /// Both devices must come to the same answer, whichever they saw first.
    func isNewer(than other: VaultSecret) -> Bool {
        if header.revision != other.header.revision { return header.revision > other.header.revision }
        if headerBytes != other.headerBytes || value != other.value {
            return (headerBytes + value).lexicographicallyPrecedes(other.headerBytes + other.value)
        }
        if locksRevision != other.locksRevision { return locksRevision > other.locksRevision }
        return locks != other.locks
            && locks.map(\.box.ciphertext).flatMap(Array.init).lexicographicallyPrecedes(other.locks.map(\.box.ciphertext).flatMap(Array.init))
    }
}

extension HybridPublicKey {
    /// Names this key among the locks of a secret.
    var id: Data {
        Data(SHA256.hash(data: Data(SHA256.hash(data: p256)) + Data(SHA256.hash(data: mlkem))).prefix(16))
    }
}

public enum VaultDevice: String, Codable, Sendable, CaseIterable {
    case mac, phone
    public var other: VaultDevice { self == .mac ? .phone : .mac }
}

/// One device's approval key.
struct Member: Codable, Sendable, Equatable {
    struct Offer: Codable, Sendable, Equatable {
        var key: HybridPublicKey
        var revision: Int
    }
    var key: HybridPublicKey?
    var revision = 0
    /// Sent by that device, and not yet allowed here.
    var offered: Offer?
}

/// All secrets and who can open them. Every device has a whole copy.
public struct Vault: Codable, Sendable, Equatable {
    /// Hides the vault from iCloud, and proves that a device of this vault wrote a record. It opens no secret.
    private(set) var cloudKey: Data
    public private(set) var recovery: HybridPublicKey
    /// True until this vault has replaced the one in iCloud.
    var claimsCloud = true
    private var mac = Member(), phone = Member()
    private var all: [UUID: VaultSecret] = [:]

    public init(recovery: HybridPublicKey) {
        cloudKey = Self.newKey()
        self.recovery = recovery
    }

    init(cloudKey: Data, recovery: HybridPublicKey) {
        (self.cloudKey, self.recovery) = (cloudKey, recovery)
    }

    private static func newKey() -> Data { SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) } }

    /// Tells two vaults apart without giving anything away.
    public var id: Data { Data(SHA256.hash(data: Data("sealwax/vault/id/".utf8) + cloudKey).prefix(16)) }

    private var recipients: [HybridPublicKey] { [mac.key, phone.key].compactMap(\.self) + [recovery] }

    // MARK: Devices

    /// The approval key of one device. Nil without one, such as on a Mac without Touch ID.
    public func key(of device: VaultDevice) -> HybridPublicKey? { self[device].key }

    subscript(device: VaultDevice) -> Member {
        get { device == .mac ? mac : phone }
        set { if device == .mac { mac = newValue } else { phone = newValue } }
    }

    /// For this device's own key, and for one that the user just compared while pairing.
    public mutating func setKey(_ key: HybridPublicKey?, of device: VaultDevice) {
        guard self[device].key != key else { return }
        self[device] = Member(key: key, revision: self[device].revision + 1)
    }

    /// A new key that the other device sent through iCloud gets nothing until the user allows it here.
    mutating func offer(_ member: Member, of device: VaultDevice) {
        guard member.revision > self[device].revision, let key = member.key, key != self[device].key else { return }
        self[device].offered = Member.Offer(key: key, revision: member.revision)
    }

    /// Whether the other device has a new key, or lacks a lock that this device could make.
    public func canUnlockMore(with device: VaultDevice) -> Bool {
        self[device.other].offered != nil || !missingLocks(openedBy: self[device].key).isEmpty
    }

    /// What a device needs to join. It holds no secret.
    public var invitation: Vault {
        var copy = self
        copy.all = [:]
        copy.claimsCloud = false
        return copy
    }

    /// By name. Without the deleted ones.
    public var secrets: [VaultSecret] {
        all.values.filter { !$0.header.isDeleted }
            .sorted { ($0.header.name.lowercased(), $0.id.uuidString) < ($1.header.name.lowercased(), $1.id.uuidString) }
    }

    /// With the deleted ones, for iCloud.
    var records: [VaultSecret] { Array(all.values) }

    public func secret(named name: String) throws -> VaultSecret {
        let found = secrets.filter { $0.header.name == name }
        guard let secret = found.first else { throw SealwaxError.noSuchSecret(Visible.text(name)) }
        // Possible after both devices added one at the same time.
        guard found.count == 1 else { throw SealwaxError.badSecrets("Two secrets are named \(Visible.text(name)). Rename one.") }
        return secret
    }

    // MARK: Changes

    private func check(name: String, besides id: UUID? = nil) throws -> String {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...100).contains(name.count), Visible.text(name) == name, !name.contains(where: \.isNewline) else {
            throw SealwaxError.badSecrets("Use a name of 1 to 100 ordinary letters.")
        }
        guard !secrets.contains(where: { $0.id != id && $0.header.name.lowercased() == name.lowercased() }) else {
            throw SealwaxError.badSecrets("There is already a secret named \(name).")
        }
        return name
    }

    /// Needs no approval, because it only needs public keys.
    @discardableResult
    public mutating func add(name: String, kind: SecretKind, secret: Data, runsOutside: Bool = false, now: Date = .now) throws -> UUID {
        let (secret, publicKey) = try Self.checked(secret, kind)
        let header = SecretHeader(id: UUID(), name: try check(name: name), kind: kind, publicKey: publicKey, runsOutside: runsOutside ? true : nil, revision: 1,
            changedAt: now)
        all[header.id] = try VaultSecret(header, secret: secret, for: recipients)
        return header.id
    }

    /// A signing key that no person or program has ever seen.
    @discardableResult
    public mutating func createSigningKey(name: String, now: Date = .now) throws -> UUID {
        try add(name: name, kind: .signingKey, secret: Curve25519.Signing.PrivateKey().rawRepresentation, now: now)
    }

    /// Signing keys are kept as the 32 bytes, whichever way they were written: in hex as packslip does, or in Base64 as
    /// Sparkle does.
    private static func checked(_ secret: Data, _ kind: SecretKind) throws -> (Data, publicKey: Data?) {
        guard (1...65536).contains(secret.count) else { throw SealwaxError.badSecrets("A secret needs 1 to 65,536 bytes.") }
        guard kind == .signingKey else { return (secret, nil) }
        let text = String(decoding: secret, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        let candidates = [secret, Data(hex: text), Data(base64Encoded: text)]
        guard let seed = candidates.compactMap(\.self).first(where: { $0.count == 32 }) else {
            throw SealwaxError.badSecrets("This isn't an Ed25519 private key.")
        }
        return (seed, try Curve25519.Signing.PrivateKey(rawRepresentation: seed).publicKey.rawRepresentation)
    }

    /// Opening the old one proves the approval.
    public mutating func change<P, M>(
        _ id: UUID, name: String? = nil, secret: Data? = nil, runsOutside: Bool? = nil, with device: HybridKey<P, M>, now: Date = .now
    ) throws {
        guard let old = all[id], !old.header.isDeleted else { throw SealwaxError.noSuchSecret("") }
        let oldSecret = try old.open(key: old.key(with: device))
        let (new, publicKey) = try Self.checked(secret ?? oldSecret, old.header.kind)
        var header = old.header
        if let name { header.name = try check(name: name, besides: id) }
        header.publicKey = publicKey
        if let runsOutside { header.runsOutside = runsOutside ? true : nil }
        header.revision += 1
        header.changedAt = now
        all[id] = try VaultSecret(header, secret: new, for: recipients)
    }

    public mutating func delete<P, M>(_ id: UUID, with device: HybridKey<P, M>, now: Date = .now) throws {
        guard let old = all[id] else { return }
        _ = try old.key(with: device)
        // The name isn't needed anymore.
        let header = SecretHeader(
            id: id, name: "", kind: old.header.kind, publicKey: nil, revision: old.header.revision + 1, changedAt: now, isDeleted: true)
        all[id] = try VaultSecret(header, secret: Data(), for: [])
    }

    // MARK: Locks

    /// Secrets that one device can open and another can't yet.
    public func missingLocks(openedBy device: HybridPublicKey?) -> [VaultSecret] {
        guard let device else { return [] }
        return secrets.filter { secret in
            secret.isLocked(for: device) && recipients.contains { !secret.isLocked(for: $0) }
        }
    }

    /// Accepts the other device's new key. Opens the key of every secret that `device` can open, and locks it for the
    /// devices of today only.
    public mutating func relock<P, M>(with device: HybridKey<P, M>) throws {
        for name in VaultDevice.allCases {
            if let offer = self[name].offered { self[name] = Member(key: offer.key, revision: offer.revision) }
        }
        for secret in secrets where secret.isLocked(for: device.publicKey) {
            all[secret.id] = try secret.relocked(with: device, for: recipients)
        }
    }

    // MARK: iCloud

    /// Takes over what the other device changed. Never goes back to an older version.
    public mutating func merge(_ others: [VaultSecret]) {
        for other in others where all[other.id].map(other.isNewer) ?? true { all[other.id] = other }
    }

    func sealedForCloud(_ secret: VaultSecret) throws -> Data { try sealedForCloud(secret, as: secret.id.uuidString) }

    func sealedForCloud(_ value: some Encodable, as name: String) throws -> Data {
        try AES.GCM.seal(JSONEncoder().encode(value), using: SymmetricKey(data: cloudKey), authenticating: Self.context(name)).combined!
    }

    func openFromCloud<T: Decodable>(_ type: T.Type, _ data: Data, as name: String) throws -> T {
        try JSONDecoder().decode(
            type, from: AES.GCM.open(.init(combined: data), using: SymmetricKey(data: cloudKey), authenticating: Self.context(name)))
    }

    func openFromCloud(_ data: Data, id: UUID) throws -> VaultSecret {
        let secret = try openFromCloud(VaultSecret.self, data, as: id.uuidString)
        guard secret.id == id else { throw SealwaxError.protocolError }
        return secret
    }

    private static func context(_ name: String) -> Data { Data("sealwax/vault/1/\(name)".utf8) }

    /// After a device was lost. What that device still knows can't write to this vault anymore.
    mutating func changeCloudKey() { (cloudKey, claimsCloud) = (Self.newKey(), true) }

    /// Lets the recovery key read the vault from iCloud.
    func sealedCloudKey() throws -> Sealed {
        try Sealing.seal(cloudKey, to: recovery, for: .recovery, context: Data("cloud-key".utf8))
    }

    static func recovered<P, M>(_ box: Sealed, with key: HybridKey<P, M>) throws -> Vault {
        Vault(
            cloudKey: try Sealing.open(box, with: key, for: .recovery, context: Data("cloud-key".utf8)), recovery: key.publicKey)
    }
}

extension Data {
    init?(hex: String) {
        guard hex.count % 2 == 0, hex.allSatisfy(\.isHexDigit), hex.allSatisfy(\.isASCII) else { return nil }
        let digits = hex.compactMap(\.hexDigitValue)
        self.init(stride(from: 0, to: digits.count, by: 2).map { UInt8(digits[$0] << 4 | digits[$0 + 1]) })
    }
}

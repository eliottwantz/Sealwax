import CryptoKit
import Foundation

/// A secret at rest. Its key is sealed to each device's approval key, which works only after Face ID or Touch ID.
public struct VaultItem: Codable, Sendable {
    public var name: String
    var value: Data
    /// Opened by the phone.
    var wrappedKey: Sealed
    /// Opened by this Mac's Touch ID. Missing when the Mac had no Touch ID, or the item is from an older version.
    var macWrappedKey: Sealed?
    public var opensWithTouchID: Bool { macWrappedKey != nil }

    public init(name: String, secret: Data, approvalKey: DevicePublicKey, macApprovalKey: DevicePublicKey? = nil) throws {
        let key = SymmetricKey(size: .bits256)
        self.name = name
        value = try AES.GCM.seal(secret, using: key, authenticating: Data(name.utf8)).combined!
        let raw = key.withUnsafeBytes { Data($0) }, context = Data(name.utf8)
        wrappedKey = try Sealing.seal(raw, to: approvalKey, for: .item, context: context)
        macWrappedKey = try macApprovalKey.map { try Sealing.seal(raw, to: $0, for: .item, context: context) }
    }

    func open(with key: Data) throws -> Data {
        try AES.GCM.open(.init(combined: value), using: SymmetricKey(data: key), authenticating: Data(name.utf8))
    }
}

/// One secret and the environment variable that carries it to the command.
public struct SecretUse: Codable, Sendable, Hashable {
    static let vault = "op://Sealwax/"
    public var variable: String
    /// The 1Password reference, such as `op://Sealwax/Item/field`.
    public var reference: String

    public init(variable: String, reference: String) {
        self.variable = variable
        self.reference = reference
    }

    /// The reference without the vault, which is always the same.
    public var name: String { reference.hasPrefix(Self.vault) ? String(reference.dropFirst(Self.vault.count)) : reference }

    /// Refuses other vaults, hidden characters, bad variable names and a variable that is set twice.
    public static func check(_ secrets: [SecretUse]) throws {
        guard (1...20).contains(secrets.count) else { throw SealwaxError.badSecrets("Ask for 1 to 20 secrets.") }
        for secret in secrets {
            let hidden = secret.reference.unicodeScalars.contains {
                switch $0.properties.generalCategory {
                case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .unassigned: true
                default: false
                }
            }
            guard secret.reference.hasPrefix(vault), !hidden else { throw SealwaxError.badReference(secret.reference) }
            guard secret.variable.wholeMatch(of: /[A-Za-z_][A-Za-z0-9_]*/) != nil else {
                throw SealwaxError.badSecrets("Not a variable name: \(secret.variable)")
            }
        }
        guard Set(secrets.map(\.variable)).count == secrets.count else {
            throw SealwaxError.badSecrets("Each secret needs its own variable.")
        }
    }
}

/// What the phone shows and approves. The answer is bound to the hash of these exact bytes.
public struct AccessRequest: Codable, Sendable, Identifiable {
    public var id: UUID
    public var createdAt: Date
    public var expiresAt: Date
    public var macName: String
    /// Every secret the command gets.
    public var secrets: [SecretUse]
    public var command: [String]
    public var directory: String
    /// The program and the files named in its arguments. They must be unchanged when the command starts.
    public var files: [FileFingerprint]
    /// The name of the vault item that `wrappedKey` opens.
    var itemName: String
    var wrappedKey: Sealed
    var replyKey: Data

    /// Such as "Item/field" or "3 secrets".
    public var summary: String { secrets.count == 1 ? secrets[0].name : "\(secrets.count) secrets" }

    /// The command as one line, with every argument quoted and unprintable characters spelled out.
    public var displayCommand: String {
        command.map { argument in
            let plain = !argument.isEmpty && argument.unicodeScalars.allSatisfy {
                $0.isASCII && (CharacterSet.alphanumerics.contains($0) || "-_./:=@%+,".unicodeScalars.contains($0))
            }
            if plain { return argument }
            var text = ""
            for scalar in argument.unicodeScalars {
                switch scalar.properties.generalCategory {
                case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .unassigned, .surrogate:
                    text += "\\u{" + String(scalar.value, radix: 16) + "}"
                default:
                    text += scalar == "'" ? "'\\''" : String(scalar)
                }
            }
            return "'" + text + "'"
        }.joined(separator: " ")
    }
}

/// The Mac's side of one request. `replyKey` exists only for this request, so an answer works once.
public struct OutgoingRequest<ReplyKey: HPKEDiffieHellmanPrivateKey & Sendable>: Sendable
where ReplyKey.PublicKey == DevicePublicKey {
    public let request: AccessRequest
    let item: VaultItem
    let bytes: Data
    let replyKey: ReplyKey

    public init(
        item: VaultItem, secrets: [SecretUse], command: [String], directory: String, files: [FileFingerprint] = [], macName: String, lifetime: TimeInterval,
        replyKey: ReplyKey, now: Date = .now
    ) throws {
        request = AccessRequest(
            id: UUID(), createdAt: now, expiresAt: now + lifetime, macName: macName, secrets: secrets,
            command: command, directory: directory, files: files, itemName: item.name, wrappedKey: item.wrappedKey,
            replyKey: replyKey.publicKey.x963Representation)
        self.item = item
        self.replyKey = replyKey
        bytes = try JSONEncoder().encode(request)
    }

    public func sealed<K: HPKEDiffieHellmanPrivateKey>(from macKey: K, to phone: PairedPhone) throws -> Sealed
    where K.PublicKey == DevicePublicKey {
        try Sealing.seal(
            bytes, to: DevicePublicKey(x963Representation: phone.inboxKey), from: macKey, for: .request,
            context: Data(request.id.uuidString.utf8))
    }

    /// Returns the secret after an approval on this Mac. `approvalKey` must already be unlocked with Touch ID.
    public func secret<K: HPKEDiffieHellmanPrivateKey>(approvedWith approvalKey: K, now: Date = .now) throws -> Data
    where K.PublicKey == DevicePublicKey {
        guard now < request.expiresAt else { throw SealwaxError.expired }
        guard let wrapped = item.macWrappedKey else { throw SealwaxError.noTouchID }
        return try item.open(
            with: Sealing.open(wrapped, with: approvalKey, for: .item, context: Data(item.name.utf8)))
    }

    /// Returns the secret if the phone approved. Throws `denied` if it said no, or another error if the answer is forged.
    public func secret(from answer: Answer, phone: PairedPhone, now: Date = .now) throws -> Data {
        guard now < request.expiresAt else { throw SealwaxError.expired }
        let context = Data(SHA256.hash(data: bytes))
        switch answer {
        case .denied(let box):
            _ = try Sealing.open(
                box, with: replyKey, from: DevicePublicKey(x963Representation: phone.inboxKey), for: .denial,
                context: context)
            throw SealwaxError.denied
        case .approved(let box):
            let key = try Sealing.open(
                box, with: replyKey, from: DevicePublicKey(x963Representation: phone.approvalKey), for: .approval,
                context: context)
            return try item.open(with: key)
        }
    }
}

public enum Answer: Codable, Sendable {
    case approved(Sealed)
    case denied(Sealed)
}

/// The phone's side of one request.
public struct IncomingRequest: Sendable, Identifiable {
    public let request: AccessRequest
    let bytes: Data
    public var id: UUID { request.id }

    public init<K: HPKEDiffieHellmanPrivateKey>(
        _ box: Sealed, id: UUID, inboxKey: K, macKey: DevicePublicKey
    ) throws where K.PublicKey == DevicePublicKey {
        bytes = try Sealing.open(box, with: inboxKey, from: macKey, for: .request, context: Data(id.uuidString.utf8))
        request = try JSONDecoder().decode(AccessRequest.self, from: bytes)
        guard request.id == id else { throw SealwaxError.protocolError }
    }

    /// `approvalKey` must already be unlocked with Face ID.
    public func approve<K: HPKEDiffieHellmanPrivateKey>(with approvalKey: K, now: Date = .now) throws -> Answer
    where K.PublicKey == DevicePublicKey {
        guard now < request.expiresAt else { throw SealwaxError.expired }
        let key = try Sealing.open(
            request.wrappedKey, with: approvalKey, for: .item, context: Data(request.itemName.utf8))
        return .approved(try Sealing.seal(
            key, to: DevicePublicKey(x963Representation: request.replyKey), from: approvalKey, for: .approval,
            context: Data(SHA256.hash(data: bytes))))
    }

    public func deny<K: HPKEDiffieHellmanPrivateKey>(with inboxKey: K) throws -> Answer
    where K.PublicKey == DevicePublicKey {
        .denied(try Sealing.seal(
            Data(), to: DevicePublicKey(x963Representation: request.replyKey), from: inboxKey, for: .denial,
            context: Data(SHA256.hash(data: bytes))))
    }
}

import CryptoKit
import Foundation

/// A secret at rest. Its key is sealed to the phone's approval key, so the Mac can't open it alone.
public struct VaultItem: Codable, Sendable {
    public var name: String
    var value: Data
    var wrappedKey: Sealed

    public init(name: String, secret: Data, approvalKey: DevicePublicKey) throws {
        let key = SymmetricKey(size: .bits256)
        self.name = name
        value = try AES.GCM.seal(secret, using: key, authenticating: Data(name.utf8)).combined!
        wrappedKey = try Sealing.seal(
            key.withUnsafeBytes { Data($0) }, to: approvalKey, for: .item, context: Data(name.utf8))
    }

    func open(with key: Data) throws -> Data {
        try AES.GCM.open(.init(combined: value), using: SymmetricKey(data: key), authenticating: Data(name.utf8))
    }
}

/// What the phone shows and approves. The answer is bound to the hash of these exact bytes.
public struct AccessRequest: Codable, Sendable, Identifiable {
    public var id: UUID
    public var createdAt: Date
    public var expiresAt: Date
    public var macName: String
    /// The 1Password reference of the secret, such as `op://Sealwax/Item/field`.
    public var reference: String
    /// The environment variable that carries it to the command.
    public var variable: String
    public var command: [String]
    public var directory: String
    /// The name of the vault item that `wrappedKey` opens.
    var itemName: String
    var wrappedKey: Sealed
    var replyKey: Data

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
        item: VaultItem, reference: String, variable: String, command: [String], directory: String, macName: String, lifetime: TimeInterval,
        replyKey: ReplyKey, now: Date = .now
    ) throws {
        request = AccessRequest(
            id: UUID(), createdAt: now, expiresAt: now + lifetime, macName: macName, reference: reference,
            variable: variable, command: command, directory: directory, itemName: item.name, wrappedKey: item.wrappedKey,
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

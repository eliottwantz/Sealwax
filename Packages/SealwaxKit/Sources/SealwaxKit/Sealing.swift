import CryptoKit
import Foundation

public typealias DevicePublicKey = P256.KeyAgreement.PublicKey

/// What a box is for. It is mixed into the encryption, so a box made for one purpose never opens as another.
public enum Purpose: String, Sendable {
    case pairing, request, approval, denial, item
}

/// An HPKE box: only the recipient's private key opens it.
public struct Sealed: Codable, Sendable, Equatable {
    public var encapsulatedKey: Data
    public var ciphertext: Data
}

public enum Sealing {
    static let suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256

    static func info(_ purpose: Purpose, _ context: Data) -> Data {
        Data("sealwax/1/\(purpose.rawValue)/".utf8) + context
    }

    /// Anyone could have made this box. Used for vault items, whose name is bound as `context`.
    public static func seal(_ data: Data, to recipient: DevicePublicKey, for purpose: Purpose, context: Data) throws -> Sealed {
        var sender = try HPKE.Sender(recipientKey: recipient, ciphersuite: suite, info: info(purpose, context))
        return Sealed(encapsulatedKey: sender.encapsulatedKey, ciphertext: try sender.seal(data))
    }

    public static func open<K: HPKEDiffieHellmanPrivateKey>(
        _ box: Sealed, with key: K, for purpose: Purpose, context: Data
    ) throws -> Data where K.PublicKey == DevicePublicKey {
        var recipient = try HPKE.Recipient(
            privateKey: key, ciphersuite: suite, info: info(purpose, context), encapsulatedKey: box.encapsulatedKey)
        return try recipient.open(box.ciphertext)
    }

    /// Only the holder of `sender` could have made this box.
    public static func seal<K: HPKEDiffieHellmanPrivateKey>(
        _ data: Data, to recipient: DevicePublicKey, from sender: K, for purpose: Purpose, context: Data
    ) throws -> Sealed where K.PublicKey == DevicePublicKey {
        var hpke = try HPKE.Sender(
            recipientKey: recipient, ciphersuite: suite, info: info(purpose, context), authenticatedBy: sender)
        return Sealed(encapsulatedKey: hpke.encapsulatedKey, ciphertext: try hpke.seal(data))
    }

    public static func open<K: HPKEDiffieHellmanPrivateKey>(
        _ box: Sealed, with key: K, from sender: DevicePublicKey, for purpose: Purpose, context: Data
    ) throws -> Data where K.PublicKey == DevicePublicKey {
        var recipient = try HPKE.Recipient(
            privateKey: key, ciphersuite: suite, info: info(purpose, context), encapsulatedKey: box.encapsulatedKey,
            authenticatedBy: sender)
        return try recipient.open(box.ciphertext)
    }
}

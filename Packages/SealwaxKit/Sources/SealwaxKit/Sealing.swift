import CryptoKit
import Foundation

public typealias DevicePublicKey = P256.KeyAgreement.PublicKey

/// What a box is for. It is mixed into the encryption, so a box made for one purpose never opens as another.
public enum Purpose: String, Sendable {
    case pairing, approval, denial, item, recovery, welcome, grant
    /// The number goes up when a device must not show a request that it doesn't fully understand.
    case request = "request-4"
}

/// A recipient's two public keys. Whoever records a box must break both P-256 and ML-KEM-768 to open it, so a quantum
/// computer isn't enough, and neither is a flaw in the newer ML-KEM.
public struct HybridPublicKey: Codable, Sendable, Equatable {
    public var p256: Data
    public var mlkem: Data

    public init(p256: DevicePublicKey, mlkem: MLKEM768.PublicKey) {
        self.p256 = p256.x963Representation
        self.mlkem = mlkem.rawRepresentation
    }

    init(p256: Data, mlkem: Data) throws {
        _ = try DevicePublicKey(x963Representation: p256)
        _ = try MLKEM768.PublicKey(rawRepresentation: mlkem)
        self.p256 = p256
        self.mlkem = mlkem
    }
}

/// The recipient's side of `HybridPublicKey`. The P-256 key may need Face ID or Touch ID, the ML-KEM key never does.
public struct HybridKey<P: HPKEDiffieHellmanPrivateKey & Sendable, M: KEMPrivateKey>: Sendable
where P.PublicKey == DevicePublicKey, M.PublicKey == MLKEM768.PublicKey {
    public let p256: P
    public let mlkem: M

    public init(p256: P, mlkem: M) {
        self.p256 = p256
        self.mlkem = mlkem
    }

    public var publicKey: HybridPublicKey { HybridPublicKey(p256: p256.publicKey, mlkem: mlkem.publicKey) }
}

/// An HPKE box: only the recipient's private keys open it.
public struct Sealed: Codable, Sendable, Equatable {
    public var encapsulatedKey: Data
    /// The ML-KEM part. Missing only when pairing, where the code on the Mac's screen takes its place.
    public var mlkemCiphertext: Data?
    public var ciphertext: Data
}

/// HPKE (RFC 9180) with P-256. The ML-KEM-768 secret goes in as HPKE's pre-shared key, with its ciphertext as the
/// key's identifier, so that both are part of the encryption key.
public enum Sealing {
    static let suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256

    static func info(_ purpose: Purpose, _ context: Data) -> Data {
        Data("sealwax/2/\(purpose.rawValue)/".utf8) + context
    }

    private static func encapsulate(to recipient: HybridPublicKey) throws -> (DevicePublicKey, KEM.EncapsulationResult) {
        (
            try DevicePublicKey(x963Representation: recipient.p256),
            try MLKEM768.PublicKey(rawRepresentation: recipient.mlkem).encapsulate()
        )
    }

    /// Anyone could have made this box. Used for vault items, whose name is bound as `context`.
    public static func seal(_ data: Data, to recipient: HybridPublicKey, for purpose: Purpose, context: Data) throws -> Sealed {
        let (key, kem) = try encapsulate(to: recipient)
        var sender = try HPKE.Sender(
            recipientKey: key, ciphersuite: suite, info: info(purpose, context), presharedKey: kem.sharedSecret,
            presharedKeyIdentifier: kem.encapsulated)
        return Sealed(
            encapsulatedKey: sender.encapsulatedKey, mlkemCiphertext: kem.encapsulated, ciphertext: try sender.seal(data))
    }

    public static func open<P, M>(
        _ box: Sealed, with key: HybridKey<P, M>, for purpose: Purpose, context: Data
    ) throws -> Data {
        guard let encapsulated = box.mlkemCiphertext else { throw SealwaxError.protocolError }
        var recipient = try HPKE.Recipient(
            privateKey: key.p256, ciphersuite: suite, info: info(purpose, context), encapsulatedKey: box.encapsulatedKey,
            presharedKey: key.mlkem.decapsulate(encapsulated), presharedKeyIdentifier: encapsulated)
        return try recipient.open(box.ciphertext)
    }

    /// Mixes the secret that both devices got while pairing into the ML-KEM secret.
    private static func mix(_ shared: SymmetricKey, _ channel: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: shared, salt: channel, info: Data("sealwax/channel/1".utf8), outputByteCount: 32)
    }

    /// Only the paired device that holds `sender` and `channel` could have made this box. A quantum computer could find
    /// `sender`, but not `channel`: it went from screen to camera, or encrypted with what did.
    public static func seal<K: HPKEDiffieHellmanPrivateKey>(
        _ data: Data, to recipient: HybridPublicKey, from sender: K, channel: Data, for purpose: Purpose, context: Data
    ) throws -> Sealed where K.PublicKey == DevicePublicKey {
        let (key, kem) = try encapsulate(to: recipient)
        var hpke = try HPKE.Sender(
            recipientKey: key, ciphersuite: suite, info: info(purpose, context), authenticatedBy: sender,
            presharedKey: mix(kem.sharedSecret, channel), presharedKeyIdentifier: kem.encapsulated)
        return Sealed(
            encapsulatedKey: hpke.encapsulatedKey, mlkemCiphertext: kem.encapsulated, ciphertext: try hpke.seal(data))
    }

    public static func open<P, M>(
        _ box: Sealed, with key: HybridKey<P, M>, from sender: DevicePublicKey, channel: Data, for purpose: Purpose, context: Data
    ) throws -> Data {
        guard channel.count == 32, let encapsulated = box.mlkemCiphertext else { throw SealwaxError.protocolError }
        var recipient = try HPKE.Recipient(
            privateKey: key.p256, ciphersuite: suite, info: info(purpose, context), encapsulatedKey: box.encapsulatedKey,
            authenticatedBy: sender, presharedKey: mix(key.mlkem.decapsulate(encapsulated), channel),
            presharedKeyIdentifier: encapsulated)
        return try recipient.open(box.ciphertext)
    }
}

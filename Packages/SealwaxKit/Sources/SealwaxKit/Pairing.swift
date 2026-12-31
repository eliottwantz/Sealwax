import CryptoKit
import Foundation

/// Shown by the Mac as a QR code. The one-time code proves to the Mac that the phone saw its screen.
public struct PairingOffer: Codable, Sendable {
    static let prefix = "sealwax-pair:"
    public var id: UUID
    public var macKey: Data
    public var code: Data

    public init(macKey: DevicePublicKey) {
        id = UUID()
        self.macKey = macKey.x963Representation
        code = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    }

    public var text: String {
        get throws { Self.prefix + (try JSONEncoder().encode(self)).base64EncodedString() }
    }

    public init(text: String) throws {
        guard text.hasPrefix(Self.prefix), let data = Data(base64Encoded: String(text.dropFirst(Self.prefix.count)))
        else { throw SealwaxError.notAPairingCode }
        self = try JSONDecoder().decode(Self.self, from: data)
        _ = try DevicePublicKey(x963Representation: macKey)
    }
}

public struct PairedPhone: Codable, Sendable {
    public var name: String
    /// Opens requests without Face ID, so that they can be shown.
    public var inboxKey: Data
    /// Unlocks secrets. The phone's Secure Enclave uses it only after Face ID.
    public var approvalKey: Data
    /// The ML-KEM half of both keys.
    public var mlkemKey: Data

    /// Where requests go.
    public var inbox: HybridPublicKey { get throws { try HybridPublicKey(p256: inboxKey, mlkem: mlkemKey) } }
    /// What secrets are sealed to.
    public var approval: HybridPublicKey { get throws { try HybridPublicKey(p256: approvalKey, mlkem: mlkemKey) } }

    public init(
        name: String, inboxKey: DevicePublicKey, approvalKey: DevicePublicKey, mlkemKey: MLKEM768.PublicKey
    ) {
        self.name = name
        self.inboxKey = inboxKey.x963Representation
        self.approvalKey = approvalKey.x963Representation
        self.mlkemKey = mlkemKey.rawRepresentation
    }

    /// Six digits that both screens show after pairing. They differ if another iPhone answered the Mac's code first.
    public func confirmation(with macKey: DevicePublicKey) -> String {
        var hasher = SHA256()
        for part in [macKey.x963Representation, inboxKey, approvalKey, mlkemKey] {
            hasher.update(data: SHA256.hash(data: part).withUnsafeBytes { Data($0) })
        }
        let number = hasher.finalize().prefix(8).reduce(UInt64(0)) { $0 << 8 | UInt64($1) } % 1_000_000
        let digits = String(format: "%06llu", number)
        return digits.prefix(3) + " " + digits.suffix(3)
    }

    /// The code on the Mac's screen never travels over iCloud, so no quantum computer can recover it from there.
    public func sealed(for offer: PairingOffer) throws -> Sealed {
        var sender = try HPKE.Sender(
            recipientKey: DevicePublicKey(x963Representation: offer.macKey), ciphersuite: Sealing.suite,
            info: Sealing.info(.pairing, Data(offer.id.uuidString.utf8)),
            presharedKey: SymmetricKey(data: offer.code), presharedKeyIdentifier: Data(offer.id.uuidString.utf8))
        return Sealed(encapsulatedKey: sender.encapsulatedKey, ciphertext: try sender.seal(JSONEncoder().encode(self)))
    }

    public static func open<K: HPKEDiffieHellmanPrivateKey>(
        _ box: Sealed, offer: PairingOffer, macKey: K
    ) throws -> PairedPhone where K.PublicKey == DevicePublicKey {
        var recipient = try HPKE.Recipient(
            privateKey: macKey, ciphersuite: Sealing.suite,
            info: Sealing.info(.pairing, Data(offer.id.uuidString.utf8)), encapsulatedKey: box.encapsulatedKey,
            presharedKey: SymmetricKey(data: offer.code), presharedKeyIdentifier: Data(offer.id.uuidString.utf8))
        let phone = try JSONDecoder().decode(Self.self, from: recipient.open(box.ciphertext))
        _ = try (phone.inbox, phone.approval)
        return phone
    }
}

public enum SealwaxError: LocalizedError, Equatable {
    case notAPairingCode, notPaired, notConnected, badReference(String), badSecrets(String), expired, denied, noTouchID, alreadyHandled, unreachable, fileChanged(String), notAFile(String), badRecoveryKey, noSuchSecret(String), notLockedForThisDevice(String), commandNotFound(String), secretUnavailable(String), protocolError

    public var errorDescription: String? {
        switch self {
        case .notAPairingCode: "This isn't a Sealwax pairing code."
        case .notPaired: "No iPhone is paired yet."
        case .notConnected: "1Password isn't connected yet."
        case .badReference(let text): "Not a secret in the Sealwax vault: \(text)"
        case .badSecrets(let reason): reason
        case .expired: "The request expired."
        case .noTouchID: "Connect 1Password again to approve with Touch ID."
        case .alreadyHandled: "This request was already answered or stopped."
        case .unreachable: "iCloud can't be reached, so your Mac didn't get your answer. Check your connection and try again."
        case .notAFile(let path): "Not run: \(path) is a pipe or a device, so its contents can't be checked."
        case .fileChanged(let path): "Not run: \(path) changed after the request."
        case .badRecoveryKey: "This isn't the whole recovery key. Check it for a typing mistake."
        case .noSuchSecret(let name): "There is no secret named \(name) in Sealwax."
        case .notLockedForThisDevice(let name): "This device can't open \(name) yet. Open Sealwax on your other device to allow it."
        case .denied: "The request was denied."
        case .commandNotFound(let name): "Command not found: \(name)"
        case .secretUnavailable(let reason): "1Password didn't return the secret: \(reason)"
        case .protocolError: "Sealwax received a message it doesn't understand."
        }
    }
}

import CryptoKit
import Foundation

/// Signatures in OpenSSH's format, as Git, jj and GitHub expect them.
/// https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig
public enum SSHSignature {
    static let keyType = "ecdsa-sha2-nistp256"

    /// The line for GitHub, `allowed_signers` and `user.signingkey`.
    public static func publicKeyLine(_ key: P256.Signing.PublicKey) -> String {
        "\(keyType) \(publicKeyBlob(key).base64EncodedString())"
    }

    /// `sign` gets the bytes to sign and returns an ECDSA signature over their SHA-256.
    public static func make(
        message: Data, namespace: String, key: P256.Signing.PublicKey,
        sign: (Data) throws -> P256.Signing.ECDSASignature
    ) throws -> String {
        let hash = "sha512"
        let signed = Data("SSHSIG".utf8) + field(namespace) + field("") + field(hash)
            + field(Data(SHA512.hash(data: message)))
        let raw = try sign(signed).rawRepresentation
        let signature = field(keyType) + field(integer(raw.prefix(32)) + integer(raw.suffix(32)))
        let blob = Data("SSHSIG".utf8) + Data([0, 0, 0, 1]) + field(publicKeyBlob(key)) + field(namespace) + field("")
            + field(hash) + field(signature)
        var lines = ["-----BEGIN SSH SIGNATURE-----"]
        var rest = blob.base64EncodedString()[...]
        while !rest.isEmpty {
            lines.append(String(rest.prefix(70)))
            rest = rest.dropFirst(70)
        }
        return (lines + ["-----END SSH SIGNATURE-----", ""]).joined(separator: "\n")
    }

    static func publicKeyBlob(_ key: P256.Signing.PublicKey) -> Data {
        field(keyType) + field("nistp256") + field(key.x963Representation)
    }

    private static func field(_ text: String) -> Data { field(Data(text.utf8)) }

    private static func field(_ data: Data) -> Data {
        withUnsafeBytes(of: UInt32(data.count).bigEndian) { Data($0) } + data
    }

    /// A positive number without leading zeros, except one that keeps the top bit clear.
    private static func integer(_ bytes: Data) -> Data {
        var number = Data(bytes.drop { $0 == 0 })
        if let first = number.first, first >= 0x80 { number.insert(0, at: 0) }
        return field(number)
    }
}

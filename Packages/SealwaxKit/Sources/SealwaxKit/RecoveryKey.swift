import CryptoKit
import Foundation

/// Opens every secret without Face ID, for when both devices are lost. Shown once and never saved: only its public half
/// stays on the devices.
public struct RecoveryKey: Sendable {
    public typealias Pair = HybridKey<P256.KeyAgreement.PrivateKey, MLKEM768.PrivateKey>
    private static let letters = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    private let seed: Data

    public init() { seed = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) } }

    /// Accepts what people write by hand: small letters, missing spaces, O for 0, and I or L for 1.
    public init(text: String) throws {
        var bytes = Data(), bits = 0, count = 0
        for letter in Self.withoutNumbers(text.uppercased()) where !letter.isWhitespace && letter != "-" {
            let letter: Character = letter == "O" ? "0" : letter == "I" || letter == "L" ? "1" : letter
            guard let value = Self.letters.firstIndex(of: letter) else { throw SealwaxError.badRecoveryKey }
            (bits, count) = (bits << 5 | value, count + 5)
            if count >= 8 {
                count -= 8
                bytes.append(UInt8(bits >> count))
                bits &= (1 << count) - 1
            }
        }
        guard bytes.count == 35, count == 0, Self.check(bytes.prefix(32)) == bytes.suffix(3) else { throw SealwaxError.badRecoveryKey }
        seed = bytes.prefix(32)
    }

    /// 14 groups of 4 letters. The last three bytes find a typing mistake.
    public var groups: [String] {
        var text = "", bits = 0, count = 0
        for byte in seed + Self.check(seed) {
            (bits, count) = (bits << 8 | Int(byte), count + 8)
            while count >= 5 {
                count -= 5
                text.append(Self.letters[bits >> count])
                bits &= (1 << count) - 1
            }
        }
        return stride(from: 0, to: text.count, by: 4).map { String(text.dropFirst($0).prefix(4)) }
    }

    /// One group on each line, numbered, to find the groups asked for.
    public var numberedText: String { groups.enumerated().map { "\($0 + 1). \($1)" }.joined(separator: "\n") }

    /// Takes the numbers out in order, so that it still works if the lines were joined together, as in `T6096. SN9B`.
    private static func withoutNumbers(_ text: String) -> String {
        var text = text, start = 0
        for number in 1...14 {
            guard let range = text.range(of: "\(number).", range: text.index(text.startIndex, offsetBy: start)..<text.endIndex)
            else { break }
            start = text.distance(from: text.startIndex, to: range.lowerBound)
            text.removeSubrange(range)
        }
        return text
    }

    private static func check(_ seed: Data) -> Data { Data(SHA256.hash(data: Data("sealwax/recovery/check/".utf8) + seed).prefix(3)) }

    public var pair: Pair {
        get throws {
            func derive(_ name: String, _ count: Int) -> Data {
                HKDF<SHA256>.deriveKey(
                    inputKeyMaterial: SymmetricKey(data: seed), info: Data("sealwax/recovery/1/\(name)".utf8), outputByteCount: count
                ).withUnsafeBytes { Data($0) }
            }
            // Fails for about one key in 2^32, always at creation and never later, because it gives the same answer each time.
            return Pair(
                p256: try .init(rawRepresentation: derive("p256", 32)),
                mlkem: try .init(seedRepresentation: derive("mlkem768", 64), publicKey: nil))
        }
    }
}

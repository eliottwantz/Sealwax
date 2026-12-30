import Foundation

/// Hides a secret in a command's output, even when it is split between two reads.
/// This catches accidents. A command that wants to disguise the secret still can.
public struct Masker: Sendable {
    static let replacement = Data("<secret>".utf8)
    let needles: [Data]
    let longest: Int
    var pending = Data()

    public init(secret: Data) {
        let base64 = secret.base64EncodedString()
        let hex = secret.map { String(format: "%02x", $0) }.joined()
        needles = [
            secret, Data(base64.utf8), Data(base64.replacing("=", with: "").utf8), Data(hex.utf8),
            Data(hex.uppercased().utf8),
        ].filter { !$0.isEmpty }.sorted { $0.count > $1.count }
        longest = needles.first?.count ?? 0
    }

    public mutating func mask(_ chunk: Data) -> Data {
        pending.append(chunk)
        return drain(final: false)
    }

    public mutating func finish() -> Data { drain(final: true) }

    private mutating func drain(final: Bool) -> Data {
        let bytes = [UInt8](pending)
        var output = Data()
        var index = 0
        // Until the end, stop where a needle could still be completed by the next chunk.
        while index < bytes.count, final || bytes.count - index >= longest {
            if let needle = needles.first(where: { bytes[index...].starts(with: $0) }) {
                output.append(Self.replacement)
                index += needle.count
            } else {
                output.append(bytes[index])
                index += 1
            }
        }
        pending = Data(bytes[index...])
        return output
    }
}

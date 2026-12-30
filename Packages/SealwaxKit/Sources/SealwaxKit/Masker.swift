import Foundation

/// Hides secrets in a command's output, even when one is split between two reads.
/// This catches accidents. A command that wants to disguise a secret still can.
public struct Masker: Sendable {
    static let replacement = Data("<secret>".utf8)
    /// Longest first, so that a secret containing another one is hidden whole.
    let needles: [[UInt8]]
    var pending: [UInt8] = []

    public init(secrets: [Data]) {
        var forms = Set<Data>()
        for secret in secrets {
            let base64 = secret.base64EncodedString()
            let hex = secret.map { String(format: "%02x", $0) }.joined()
            forms.formUnion([
                secret, Data(base64.utf8), Data(base64.replacing("=", with: "").utf8), Data(hex.utf8),
                Data(hex.uppercased().utf8),
            ])
            // A key file may be printed line by line. Short lines are too common to hide.
            let lines = secret.split(whereSeparator: { $0 == 10 || $0 == 13 })
            if lines.count > 1 { forms.formUnion(lines.filter { $0.count >= 8 }.map { Data($0) }) }
        }
        needles = forms.filter { !$0.isEmpty }.map { [UInt8]($0) }.sorted { $0.count > $1.count }
    }

    public mutating func mask(_ chunk: Data) -> Data {
        pending += chunk
        return drain(final: false)
    }

    public mutating func finish() -> Data { drain(final: true) }

    private mutating func drain(final: Bool) -> Data {
        var output = Data()
        var index = 0
        scan: while index < pending.count {
            let rest = pending[index...]
            for needle in needles where needle[0] == pending[index] {
                if rest.count < needle.count {
                    // Holds back only what could still become this secret.
                    if !final, needle.starts(with: rest) { break scan }
                } else if rest.starts(with: needle) {
                    output.append(Self.replacement)
                    index += needle.count
                    continue scan
                }
            }
            output.append(pending[index])
            index += 1
        }
        pending.removeFirst(index)
        return output
    }
}

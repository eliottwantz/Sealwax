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
            // Printing often adds or drops the line break at the end, and that changes the encoded forms.
            let text = String(decoding: secret, as: UTF8.self)
            let trimmed = Data(text.trimmingCharacters(in: .whitespacesAndNewlines).utf8)
            for value in [secret, trimmed, trimmed + [10]] where !value.isEmpty {
                let base64 = value.base64EncodedString()
                let hex = value.map { String(format: "%02x", $0) }.joined()
                let urlSafe = base64.replacing("+", with: "-").replacing("/", with: "_")
                for form in [base64, urlSafe] { forms.formUnion([Data(form.utf8), Data(form.replacing("=", with: "").utf8)]) }
                forms.formUnion([Data(hex.utf8), Data(hex.uppercased().utf8)])
                for width in [64, 76] where base64.utf8.count > width { for form in [base64, urlSafe] {
                    let characters = Array(form.utf8)
                    for start in stride(from: 0, to: characters.count, by: width) {
                        let line = characters[start..<min(start + width, characters.count)]
                        if line.count >= 8 { forms.insert(Data(line)) }
                    }
                } }
            }
            // Inside a longer Base64 text, such as a `user:password` header, the characters depend on where the secret
            // starts in a group of three bytes. Those at its ends also hold bits of what is next to it, so they stay.
            for offset in 0..<3 {
                let encoded = (Data(count: offset) + trimmed).base64EncodedString().utf8
                let first = offset == 0 ? 0 : offset + 1
                let inner = encoded.prefix((offset + trimmed.count) * 8 / 6).dropFirst(first)
                guard inner.count >= 8 else { continue }
                let text = String(decoding: Array(inner), as: UTF8.self)
                forms.formUnion([Data(text.utf8), Data(text.replacing("+", with: "-").replacing("/", with: "_").utf8)])
            }
            forms.formUnion([secret, trimmed])
            if String(data: secret, encoding: .utf8) != nil {
                let trimmed = String(decoding: trimmed, as: UTF8.self)
                let unreserved = CharacterSet(charactersIn: "-._~").union(.init(charactersIn: "a"..."z"))
                    .union(.init(charactersIn: "A"..."Z")).union(.init(charactersIn: "0"..."9"))
                if let encoded = trimmed.addingPercentEncoding(withAllowedCharacters: unreserved) {
                    // Hex digits in either case, and a form's `+` for a space.
                    let small = encoded.replacing(/%[0-9A-F]{2}/) { $0.output.lowercased() }
                    for form in [encoded, small] {
                        forms.formUnion([Data(form.utf8), Data(form.replacing("%20", with: "+").utf8)])
                    }
                }
                if let quoted = try? JSONEncoder().encode(trimmed) {
                    forms.insert(quoted.dropFirst().dropLast())
                    forms.insert(Data(String(decoding: quoted.dropFirst().dropLast(), as: UTF8.self).replacing("\\/", with: "/").utf8))
                }
            }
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

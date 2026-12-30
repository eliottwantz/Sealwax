import Foundation

/// Text from a request, for showing to someone who must be able to trust what they see.
public enum Visible {
    /// Longer gaps could push the end of a text out of sight.
    static let longestGap = 40

    /// Characters that show nothing, look like an ordinary space, or change the order of the others.
    static func isHidden(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .unassigned, .surrogate: true
        case .spaceSeparator: scalar != " "
        // The braille pattern without dots.
        default: scalar.properties.isDefaultIgnorableCodePoint || scalar == "\u{2800}"
        }
    }

    /// Spells out hidden characters and long gaps. `lines` keeps line breaks and tabs, so that a script can be read.
    public static func text(_ text: String, lines: Bool = false) -> String {
        var result = "", gap = ""
        func endGap() {
            result += gap.count > longestGap ? "[\(gap.count) spaces]" : gap
            gap = ""
        }
        for scalar in text.unicodeScalars {
            if scalar == " " || (lines && scalar == "\t") { gap.unicodeScalars.append(scalar); continue }
            endGap()
            if lines, scalar == "\n" { result += "\n" } else if isHidden(scalar) {
                result += "\\u{" + String(scalar.value, radix: 16) + "}"
            } else { result.unicodeScalars.append(scalar) }
        }
        endGap()
        return result
    }

    /// Quoted for a shell unless it's plain.
    static func argument(_ argument: String) -> String {
        let plain = !argument.isEmpty && argument.unicodeScalars.allSatisfy {
            $0.isASCII && (CharacterSet.alphanumerics.contains($0) || "-_./:=@%+,".unicodeScalars.contains($0))
        }
        return plain ? argument : "'" + text(argument, lines: true).replacing("'", with: "'\\''") + "'"
    }
}

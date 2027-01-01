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

    /// Characters that reorder the text around them, or are copies of ASCII: right-to-left scripts, full-width forms and
    /// mathematical letters.
    private static func isMisleading(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.value {
        case 0x590...0x8FF, 0xFB1D...0xFDFF, 0xFE70...0xFEFF, 0x10800...0x10FFF, 0x1E800...0x1EFFF: true
        case 0xFF01...0xFF5E, 0x1D400...0x1D7FF: true
        default: false
        }
    }

    /// Greek, Cyrillic, Armenian and Cherokee letters, many of which look like Latin ones.
    private static func isLookalike(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.value {
        case 0x370...0x58F, 0x13A0...0x13FF, 0x1C80...0x1C8F, 0x1F00...0x1FFF, 0x2DE0...0x2DFF, 0xA640...0xA69F, 0xAB70...0xABBF: true
        default: false
        }
    }

    /// Where lookalikes share a word with Latin letters. A word in one script is ordinary text.
    private static func mixedPositions(_ scalars: [Unicode.Scalar]) -> Set<Int> {
        var result = Set<Int>(), found: [Int] = [], hasLatin = false
        for (index, scalar) in scalars.enumerated() {
            if isLookalike(scalar) { found.append(index) } else if scalar.properties.isAlphabetic {
                hasLatin = hasLatin || scalar.value < 0x250
            } else if !scalar.properties.isDefaultIgnorableCodePoint, scalar.properties.generalCategory != .nonspacingMark {
                if hasLatin { result.formUnion(found) }
                (found, hasLatin) = ([], false)
            }
        }
        return hasLatin ? result.union(found) : result
    }

    /// More marks on one letter than any language needs. They would pile up over the lines around it.
    private static let mostMarks = 3

    /// Spells out hidden or misleading characters and long gaps. `lines` keeps line breaks and tabs, so that a script can be read.
    public static func text(_ text: String, lines: Bool = false) -> String {
        var result = "", gap = "", marks = 0
        func endGap() {
            result += gap.count > longestGap ? "[\(gap.count) spaces]" : gap
            gap = ""
        }
        let scalars = Array(text.unicodeScalars), mixed = mixedPositions(scalars)
        for (index, scalar) in scalars.enumerated() {
            marks = [.nonspacingMark, .enclosingMark].contains(scalar.properties.generalCategory) ? marks + 1 : 0
            if scalar == " " || (lines && scalar == "\t") { gap.unicodeScalars.append(scalar); continue }
            endGap()
            if lines, scalar == "\n" { result += "\n" } else if isHidden(scalar) || isMisleading(scalar) || mixed.contains(index) || marks > mostMarks {
                result += "\\u{" + String(scalar.value, radix: 16) + "}"
            } else { result.unicodeScalars.append(scalar) }
        }
        endGap()
        return result
    }

    /// Quoted for a shell unless it's plain.
    public static func argument(_ argument: String) -> String {
        let plain = !argument.isEmpty && argument.unicodeScalars.allSatisfy {
            $0.isASCII && (CharacterSet.alphanumerics.contains($0) || "-_./:=@%+,".unicodeScalars.contains($0))
        }
        return plain ? argument : "'" + text(argument, lines: true).replacing("'", with: "'\\''") + "'"
    }
}

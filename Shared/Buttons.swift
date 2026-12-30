import SwiftUI

#if os(macOS)
private let buttonHeight: CGFloat = 38
#else
private let buttonHeight: CGFloat = 52
#endif

/// Black on light, white on dark. Red would read as "stop", and belongs to the seal.
/// Drawn here because macOS dims its own buttons in the request window, which never becomes active.
struct MainButtonStyle: ButtonStyle {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.headline).foregroundStyle(scheme == .dark ? Color.black : .white)
            .frame(maxWidth: .infinity, minHeight: buttonHeight).padding(.horizontal, 12)
            .background(scheme == .dark ? Color.white : .black, in: .capsule)
            .contentShape(.capsule)
            .opacity(configuration.isPressed ? 0.7 : isEnabled ? 1 : 0.4)
    }
}

struct QuietButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.headline).foregroundStyle(Color.primary)
            .frame(maxWidth: .infinity, minHeight: buttonHeight).padding(.horizontal, 12)
            .background(.fill.secondary, in: .capsule)
            .contentShape(.capsule)
            .opacity(configuration.isPressed ? 0.6 : 1)
    }
}

/// Swaps the symbol for a spinner while the button's work runs.
struct BusyLabel: View {
    let title: LocalizedStringKey
    var symbol: String?
    let busy: Bool
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        HStack(spacing: 8) {
            if busy {
                ProgressView().controlSize(.small).tint(symbol == nil ? Color.primary : scheme == .dark ? .black : .white)
            } else if let symbol {
                Image(systemName: symbol).accessibilityHidden(true)
            }
            Text(title)
        }
    }
}

struct SealImage: View {
    let size: CGFloat
    var body: some View {
        Image("Seal").resizable().scaledToFit().frame(width: size, height: size)
            .shadow(color: .black.opacity(0.25), radius: size / 14, y: size / 24)
            .accessibilityHidden(true)
    }
}

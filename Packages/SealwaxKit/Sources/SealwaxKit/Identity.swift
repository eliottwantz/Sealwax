import Foundation

/// Debug builds are a separate app, with their own keychain group, iCloud container and folder. They can be changed and
/// debugged by any program on the developer's Mac, so they must never reach the real app's keys.
/// The same names are in the project's `SEALWAX_ID` setting.
public enum Identity {
    #if DEBUG
    public static let id = "com.develiott.Sealwax.dev"
    static let folderName = "Sealwax Dev"
    #else
    public static let id = "com.develiott.Sealwax"
    static let folderName = "Sealwax"
    #endif
    static let container = "iCloud." + id
    /// For the socket, the history and the log.
    public static let folder = URL.applicationSupportDirectory.appending(path: folderName, directoryHint: .isDirectory)
}

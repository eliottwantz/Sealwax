import Foundation
import Security

/// The certificate authorities that macOS comes with, as a file. Tools in the room check websites with it, because the
/// service of macOS for that is closed there.
enum Certificates {
    static let path = RoomLink.folder + "/certificates.pem"

    /// Read once, because that takes a moment.
    private static let text: String? = {
        var found: CFArray?
        guard SecTrustCopyAnchorCertificates(&found) == errSecSuccess, let all = found as? [SecCertificate], !all.isEmpty else { return nil }
        return all.map { certificate in
            let data = (SecCertificateCopyData(certificate) as Data).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
            return "-----BEGIN CERTIFICATE-----\n\(data)\n-----END CERTIFICATE-----\n"
        }.joined()
    }()

    static func write(group: gid_t) throws {
        guard let text else { throw RoomError("can't read the certificates of macOS") }
        let file = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard file >= 0 else { throw RoomError.system("can't write the certificates") }
        let handle = FileHandle(fileDescriptor: file, closeOnDealloc: true)
        try handle.write(contentsOf: Data(text.utf8))
        guard fchown(file, 0, group) == 0, fchmod(file, 0o640) == 0 else { throw RoomError.system("can't write the certificates") }
    }
}

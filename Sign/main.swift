import CryptoKit
import Foundation
import SealwaxKit
import Security

// Stands in for `ssh-keygen` as the signing program of Git and jj. It signs commits and tags with a key that never
// leaves this Mac's Secure Enclave, without asking. Everything else, such as checking signatures, goes to `ssh-keygen`.

typealias SigningKey = SecureEnclave.P256.Signing.PrivateKey

func fail(_ text: String) -> Never {
    FileHandle.standardError.write(Data("sealwax-sign: \(text)\n".utf8))
    exit(1)
}

/// Holds the key encrypted by the Secure Enclave. The file is useless on any other Mac.
let keyFile = URL.applicationSupportDirectory.appending(path: "Sealwax/signing-key")

func loadKey() throws -> SigningKey {
    guard let data = try? Data(contentsOf: keyFile) else { fail("There is no key yet. Run sealwax-sign --create-key.") }
    return try SigningKey(dataRepresentation: data)
}

func createKey() throws -> SigningKey {
    let folder = keyFile.deletingLastPathComponent()
    try FileManager.default.createDirectory(
        at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    // Works while the Mac is locked, once it has been unlocked after a restart.
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, nil)
    else { fail("The Secure Enclave refused the key.") }
    let key = try SigningKey(accessControl: access)
    // Never replaces a key: commits signed with it would lose their signer.
    let file = open(keyFile.path(percentEncoded: false), O_CREAT | O_EXCL | O_WRONLY, 0o600)
    guard file >= 0 else { fail("There is a key already. Run sealwax-sign --public-key to see it.") }
    try FileHandle(fileDescriptor: file, closeOnDealloc: true).write(contentsOf: key.dataRepresentation)
    return key
}

func passToSSHKeygen(_ arguments: [String]) -> Never {
    let tool = "/usr/bin/ssh-keygen"
    var pointers = ([tool] + arguments).map { strdup($0) } + [nil]
    execv(tool, &pointers)
    fail("ssh-keygen didn't start.")
}

/// Understands `-Y sign -n git -f key [-U] [file ...]`. Without a file, signs its input.
func sign(_ arguments: [String]) throws {
    var namespace: String?
    var publicKeyFile: String?
    var files: [String] = []
    var rest = arguments[...]
    while let argument = rest.popFirst() {
        switch argument {
        case "-Y": _ = rest.popFirst()
        case "-n": namespace = rest.popFirst()
        case "-f": publicKeyFile = rest.popFirst()
        case "-U", "-q": break
        case "-": break
        case _ where argument.hasPrefix("-"): fail("unknown option \(argument)")
        default: files.append(argument)
        }
    }
    guard namespace == "git" else { fail("This key signs only Git data.") }
    let key = try loadKey()
    let line = SSHSignature.publicKeyLine(key.publicKey)
    // Otherwise the signature would name another key than the one that was asked for.
    guard let publicKeyFile, let asked = try? String(contentsOfFile: publicKeyFile, encoding: .utf8)
    else { fail("The configured key can't be read. Set it to:\nkey::\(line)") }
    // jj leaves the prefix that Git needs before a key written directly in the settings.
    let askedKey = asked.hasPrefix("key::") ? asked.dropFirst(5) : asked[...]
    guard askedKey.split(whereSeparator: \.isWhitespace).prefix(2).joined(separator: " ") == line
    else { fail("Another signing key is configured. Set it to:\nkey::\(line)") }
    func signature(_ message: Data) throws -> Data {
        Data(try SSHSignature.make(message: message, namespace: "git", key: key.publicKey) {
            try key.signature(for: $0)
        }.utf8)
    }
    if files.isEmpty {
        let message = try FileHandle.standardInput.readToEnd() ?? Data()
        try FileHandle.standardOutput.write(contentsOf: signature(message))
    }
    for file in files {
        try signature(Data(contentsOf: URL(filePath: file))).write(to: URL(filePath: file + ".sig"))
    }
}

let arguments = Array(CommandLine.arguments.dropFirst())
do {
    switch arguments.first {
    case nil, "--help":
        print("""
            usage: sealwax-sign --create-key    make the signing key and show its public half
                   sealwax-sign --public-key    show the public half

            Git: gpg.ssh.program    jj: signing.backends.ssh.program
            """)
    case "--create-key": print(SSHSignature.publicKeyLine(try createKey().publicKey))
    case "--public-key": print(SSHSignature.publicKeyLine(try loadKey().publicKey))
    default:
        if let index = arguments.firstIndex(of: "-Y"), arguments.dropFirst(index + 1).first == "sign" {
            try sign(arguments)
        } else {
            passToSSHKeygen(arguments)
        }
    }
} catch { fail(error.localizedDescription) }

import CryptoKit
import Foundation

/// A secret at rest. Its key is sealed to each device's approval key, which works only after Face ID or Touch ID.
public struct VaultItem: Codable, Sendable {
    public var name: String
    var value: Data
    /// Opened by the phone.
    var wrappedKey: Sealed
    /// Opened by this Mac's Touch ID. Missing when the Mac had no Touch ID, or the item is from an older version.
    var macWrappedKey: Sealed?
    public var opensWithTouchID: Bool { macWrappedKey != nil }

    public init(name: String, secret: Data, approvalKey: HybridPublicKey, macApprovalKey: HybridPublicKey? = nil) throws {
        let key = SymmetricKey(size: .bits256)
        self.name = name
        value = try AES.GCM.seal(secret, using: key, authenticating: Data(name.utf8)).combined!
        let raw = key.withUnsafeBytes { Data($0) }, context = Data(name.utf8)
        wrappedKey = try Sealing.seal(raw, to: approvalKey, for: .item, context: context)
        macWrappedKey = try macApprovalKey.map { try Sealing.seal(raw, to: $0, for: .item, context: context) }
    }

    func open(with key: Data) throws -> Data {
        try AES.GCM.open(.init(combined: value), using: SymmetricKey(data: key), authenticating: Data(name.utf8))
    }
}

/// One secret, and how it gets to the command: in an environment variable, or on standard input when there is none.
public struct SecretUse: Codable, Sendable, Hashable {
    static let vault = "op://Sealwax/"
    public var variable: String?
    /// The 1Password reference, such as `op://Sealwax/Item/field`.
    public var reference: String

    public init(variable: String?, reference: String) {
        self.variable = variable
        self.reference = reference
    }

    /// The reference without the vault, which is always the same.
    public var name: String {
        Visible.text(reference.hasPrefix(Self.vault) ? String(reference.dropFirst(Self.vault.count)) : reference)
    }

    /// Refuses other vaults, hidden characters, bad variable names and a variable that is set twice.
    public static func check(_ secrets: [SecretUse]) throws {
        guard (1...20).contains(secrets.count) else { throw SealwaxError.badSecrets("Ask for 1 to 20 secrets.") }
        for secret in secrets {
            guard secret.reference.hasPrefix(vault), !secret.reference.unicodeScalars.contains(where: Visible.isHidden)
            else { throw SealwaxError.badReference(Visible.text(secret.reference)) }
            guard let variable = secret.variable else { continue }
            guard isVariableName(variable) else {
                throw SealwaxError.badSecrets("Not a variable name: \(Visible.text(variable))")
            }
            guard !steersPrograms(variable) else {
                throw SealwaxError.badSecrets("\(variable) has a meaning for other programs. Use another variable.")
            }
        }
        guard secrets.count(where: { $0.variable == nil }) <= 1 else {
            throw SealwaxError.badSecrets("Only one secret can go to standard input.")
        }
        guard Set(secrets.map(\.variable)).count == secrets.count else {
            throw SealwaxError.badSecrets("Each secret needs its own variable.")
        }
    }

    /// Refuses a variable that is no name, or that also holds a secret.
    public static func check(_ environment: [String: String], besides secrets: [SecretUse]) throws {
        guard environment.count <= 50 else { throw SealwaxError.badSecrets("Add at most 50 variables.") }
        for (name, value) in environment {
            guard isVariableName(name), !value.contains("\0") else {
                throw SealwaxError.badSecrets("Not a variable: \(Visible.text(name))")
            }
            guard !secrets.contains(where: { $0.variable == name }) else {
                throw SealwaxError.badSecrets("\(name) already holds a secret.")
            }
        }
    }

    /// Variables that shells and tools take as a path, an option or a command. A secret there could end up in a file name
    /// or an error message.
    private static func steersPrograms(_ name: String) -> Bool {
        let name = name.uppercased()
        return [
            "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "LANG", "PWD", "OLDPWD", "TERM", "IFS", "PS1", "PS2", "PS4", "ENV",
            "PROMPT_COMMAND", "PAGER", "EDITOR", "VISUAL", "BROWSER", "CDPATH", "FPATH", "ZDOTDIR",
        ].contains(name) || ["DYLD_", "LD_", "LC_", "XCRUN_", "BASH_"].contains(where: name.hasPrefix)
            || ["_COMMAND", "_OPTIONS", "_PAGER", "_EDITOR", "_ASKPASS", "PYTHONPATH", "NODE_PATH"].contains(where: name.hasSuffix)
    }

    private static func isVariableName(_ name: String) -> Bool { name.wholeMatch(of: /[A-Za-z_][A-Za-z0-9_]*/) != nil }
}

/// What the phone shows and approves. The answer is bound to the hash of these exact bytes.
public struct AccessRequest: Codable, Sendable, Identifiable {
    public var id: UUID
    public var createdAt: Date
    public var expiresAt: Date
    public var macName: String
    /// Every secret the command gets.
    public var secrets: [SecretUse]
    public var command: [String]
    public var directory: String
    /// Variables that the command gets on top of the fixed ones and the secrets.
    public var environment: [String: String]
    /// The program and the files named in its arguments. They must be unchanged when the command starts.
    public var files: [FileFingerprint]
    /// The name of the vault item that `wrappedKey` opens.
    var itemName: String
    var wrappedKey: Sealed
    var replyKey: HybridPublicKey

    /// Such as "Item/field" or "3 secrets".
    public var summary: String { secrets.count == 1 ? secrets[0].name : "\(secrets.count) secrets" }

    /// The command as a shell would take it: added variables, then the program and its arguments. Everything that could
    /// mislead is spelled out. Line breaks and tabs stay, so that a script can be read.
    public var displayCommand: String {
        (environment.sorted { $0.key < $1.key }.map { "\($0.key)=\(Visible.argument($0.value))" }
            + command.map(Visible.argument)).joined(separator: " ")
    }

    /// The start of the command on one line, for a prompt that has room for little more. Added variables are only
    /// counted, because a long one would push the command out.
    public var shortCommand: String {
        let line = Visible.text(command.map(Visible.argument).joined(separator: " "))
        let start = line.count > 80 ? line.prefix(80) + "…" : line
        return environment.isEmpty ? start : "\(start) (added variables: \(environment.count))"
    }
}

/// The Mac's side of one request. `replyKey` exists only for this request, so an answer works once.
public struct OutgoingRequest<P: HPKEDiffieHellmanPrivateKey & Sendable, M: KEMPrivateKey>: Sendable
where P.PublicKey == DevicePublicKey, M.PublicKey == MLKEM768.PublicKey {
    public let request: AccessRequest
    let item: VaultItem
    let bytes: Data
    let replyKey: HybridKey<P, M>

    public init(
        item: VaultItem, secrets: [SecretUse], command: [String], directory: String,
        environment: [String: String] = [:], files: [FileFingerprint] = [], macName: String, lifetime: TimeInterval,
        replyKey: HybridKey<P, M>, now: Date = .now
    ) throws {
        request = AccessRequest(
            id: UUID(), createdAt: now, expiresAt: now + lifetime, macName: macName, secrets: secrets,
            command: command, directory: directory, environment: environment, files: files, itemName: item.name, wrappedKey: item.wrappedKey,
            replyKey: replyKey.publicKey)
        self.item = item
        self.replyKey = replyKey
        bytes = try JSONEncoder().encode(request)
    }

    public func sealed<K: HPKEDiffieHellmanPrivateKey>(from macKey: K, to phone: PairedPhone) throws -> Sealed
    where K.PublicKey == DevicePublicKey {
        try Sealing.seal(
            bytes, to: phone.inbox, from: macKey, for: .request,
            context: Data(request.id.uuidString.utf8))
    }

    /// Returns the secret after an approval on this Mac. `approvalKey` must already be unlocked with Touch ID.
    public func secret<A, B>(approvedWith approvalKey: HybridKey<A, B>, now: Date = .now) throws -> Data {
        guard now < request.expiresAt else { throw SealwaxError.expired }
        guard let wrapped = item.macWrappedKey else { throw SealwaxError.noTouchID }
        return try item.open(
            with: Sealing.open(wrapped, with: approvalKey, for: .item, context: Data(item.name.utf8)))
    }

    /// Returns the secret if the phone approved. Throws `denied` if it said no, or another error if the answer is forged.
    public func secret(from answer: Answer, phone: PairedPhone, now: Date = .now) throws -> Data {
        guard now < request.expiresAt else { throw SealwaxError.expired }
        let context = Data(SHA256.hash(data: bytes))
        switch answer {
        case .denied(let box):
            _ = try Sealing.open(
                box, with: replyKey, from: DevicePublicKey(x963Representation: phone.inboxKey), for: .denial,
                context: context)
            throw SealwaxError.denied
        case .approved(let box):
            let key = try Sealing.open(
                box, with: replyKey, from: DevicePublicKey(x963Representation: phone.approvalKey), for: .approval,
                context: context)
            return try item.open(with: key)
        }
    }
}

public enum Answer: Codable, Sendable {
    case approved(Sealed)
    case denied(Sealed)
}

/// The phone's side of one request.
public struct IncomingRequest: Sendable, Identifiable {
    public let request: AccessRequest
    let bytes: Data
    public var id: UUID { request.id }

    public init<P, M>(_ box: Sealed, id: UUID, inboxKey: HybridKey<P, M>, macKey: DevicePublicKey) throws {
        bytes = try Sealing.open(box, with: inboxKey, from: macKey, for: .request, context: Data(id.uuidString.utf8))
        request = try JSONDecoder().decode(AccessRequest.self, from: bytes)
        guard request.id == id else { throw SealwaxError.protocolError }
    }

    /// `approvalKey` must already be unlocked with Face ID.
    public func approve<P, M>(with approvalKey: HybridKey<P, M>, now: Date = .now) throws -> Answer {
        guard now < request.expiresAt else { throw SealwaxError.expired }
        let key = try Sealing.open(
            request.wrappedKey, with: approvalKey, for: .item, context: Data(request.itemName.utf8))
        return .approved(try Sealing.seal(
            key, to: request.replyKey, from: approvalKey.p256, for: .approval,
            context: Data(SHA256.hash(data: bytes))))
    }

    public func deny<P, M>(with inboxKey: HybridKey<P, M>) throws -> Answer {
        .denied(try Sealing.seal(
            Data(), to: request.replyKey, from: inboxKey.p256, for: .denial,
            context: Data(SHA256.hash(data: bytes))))
    }
}

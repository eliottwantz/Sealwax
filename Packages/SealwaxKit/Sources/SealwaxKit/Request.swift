import CryptoKit
import Foundation

/// One secret, and how it gets to the command: in an environment variable, or on standard input when there is none.
public struct SecretUse: Codable, Sendable, Hashable {
    public var variable: String?
    /// The secret's name in the vault.
    public var name: String

    /// The history of earlier versions has 1Password references under this name.
    private enum CodingKeys: String, CodingKey { case variable, name = "reference" }

    public init(variable: String?, name: String) {
        self.variable = variable
        self.name = name
    }

    /// Refuses bad variable names and a variable that is set twice.
    public static func check(_ secrets: [SecretUse]) throws {
        guard (1...20).contains(secrets.count) else { throw SealwaxError.badSecrets("Ask for 1 to 20 secrets.") }
        for secret in secrets {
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
            // The path is the one exception, because most tools aren't in a system folder.
            guard !steersPrograms(name) || ["PATH", "LANG", "TERM"].contains(name) || name.hasPrefix("LC_") else {
                throw SealwaxError.badSecrets("\(name) can change what a program runs or where it looks, so it can't be added.")
            }
        }
    }

    /// Variables that shells and tools take as a path, an option or a command. A secret there could end up in a file name
    /// or an error message, and an added one could make an approved program run something that the approval doesn't show.
    private static func steersPrograms(_ name: String) -> Bool {
        let name = name.uppercased()
        return [
            "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "LANG", "PWD", "OLDPWD", "TERM", "IFS", "PS1", "PS2", "PS4", "ENV",
            "PROMPT_COMMAND", "PAGER", "EDITOR", "VISUAL", "BROWSER", "CDPATH", "FPATH", "ZDOTDIR", "SHELLOPTS", "BASHOPTS",
            "PYTHONHOME", "PYTHONSTARTUP", "PERL5LIB", "PERLLIB", "PERL5OPT", "PERL5DB", "RUBYOPT", "RUBYLIB", "CLASSPATH",
            "LESSOPEN", "LESSCLOSE", "DEVELOPER_DIR", "SDKROOT", "TOOLCHAINS", "GEM_HOME", "GEM_PATH", "MAKEFLAGS",
        ].contains(name) || ["DYLD_", "LD_", "LC_", "XCRUN_", "BASH_", "GIT_CONFIG", "GIT_SSH", "GIT_EXEC", "NPM_CONFIG_"].contains(where: name.hasPrefix)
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
    /// Nil if it runs a command. Otherwise Sealwax signs these itself, and `command` is empty.
    public var signing: SigningRequest?
    /// Nil if the command runs outside the sealed room, where it could do anything with the secret.
    public var room: RoomRequest?
    /// What the iPhone needs for each of these secrets, once. Nothing for the others in the vault.
    var keys: [LockedKey]
    var replyKey: HybridPublicKey

    /// Such as "Item/field" or "3 secrets".
    public var summary: String { secrets.count == 1 ? Visible.text(secrets[0].name) : "\(secrets.count) secrets" }

    /// The command as a shell would take it: added variables, then the program and its arguments. Everything that could
    /// mislead is spelled out. Line breaks and tabs stay, so that a script can be read.
    public var displayCommand: String {
        if let signing {
            let names = signing.files.map { Visible.argument($0.path ?? "-") }
            return (["sealwax", "sign", Visible.argument(secrets[0].name)] + names
                + (signing.format == .base64 ? [] : ["--format", signing.format.rawValue])).joined(separator: " ")
        }
        return commandLine
    }

    private var commandLine: String {
        (environment.sorted { $0.key < $1.key }.map { "\($0.key)=\(Visible.argument($0.value))" }
            + command.map(Visible.argument)).joined(separator: " ")
    }

    /// The start of the command on one line, for a prompt that has room for little more. Added variables are only
    /// counted, because a long one would push the command out.
    var shortCommand: String {
        let line = Visible.text(command.map(Visible.argument).joined(separator: " "))
        let start = line.count > 80 ? line.prefix(80) + "…" : line
        return environment.isEmpty ? start : "\(start) (added variables: \(environment.count))"
    }

    /// The title of the request on both devices.
    public var question: String {
        if let signing { return signing.files.count == 1 ? "Sign a file?" : "Sign \(signing.files.count) files?" }
        return secrets.count == 1 ? "Use a secret?" : "Use \(secrets.count) secrets?"
    }

    /// Whether the command could copy the secrets.
    public var isOutside: Bool { signing == nil && room == nil }

    /// Variables whose secret the command seems to write into what it starts. macOS shows that to every program on the Mac.
    /// Nil in the list stands for standard input. Scripts in files count too, if the command names them.
    public var exposed: [String?] {
        secrets.map(\.variable).filter { name in
            guard let name else { return command.contains { $0.contains(/\$\(\s*(cat\b|<)|`\s*cat\b|\bread\b/) } }
            return room?.named.contains(name) == true || command.contains { Self.names(name, in: $0) }
        }
    }

    /// As a whole word, because `printenv TOKEN` needs no `$`.
    static func names(_ name: String, in text: String) -> Bool {
        func isPart(_ character: Character?) -> Bool { character.map { $0 == "_" || $0.isASCII && ($0.isLetter || $0.isNumber) } ?? false }
        return text.ranges(of: name).contains { range in
            !isPart(range.lowerBound == text.startIndex ? nil : text[text.index(before: range.lowerBound)])
                && !isPart(range.upperBound == text.endIndex ? nil : text[range.upperBound])
        }
    }

    /// For the Touch ID and Face ID prompts. Starts with a small letter, as macOS puts it in a sentence.
    public var reason: String {
        signing.map { "sign \($0.summary) with \(summary)" } ?? "use \(summary)\(isOutside ? " outside the sealed room" : "") for: \(shortCommand)"
    }
}

extension AccessRequest {
    /// A signing key only signs, and nothing else can sign. A secret leaves the sealed room only if the user allowed that
    /// for it. Both devices check this, with the headers that the locks cover.
    func check(_ headers: [SecretHeader]) throws {
        for header in headers where (header.kind == .signingKey) != (signing != nil) {
            let name = Visible.text(header.name)
            throw SealwaxError.badSecrets(
                signing == nil ? "\(name) is a signing key, and no command gets it. Use sealwax sign." : "\(name) isn't a signing key.")
        }
        for header in headers where isOutside && header.runsOutside != true {
            throw SealwaxError.badSecrets(
                "\(Visible.text(header.name)) can only be used in the sealed room. Leave out --outside, or change that for this secret in Sealwax.")
        }
        guard signing == nil || (secrets.count == 1 && command.isEmpty && room == nil && signing?.files.isEmpty == false) else { throw SealwaxError.protocolError }
    }
}

/// The locked key of one secret. The lock also covers the header, so the name is the true one.
struct LockedKey: Codable, Sendable {
    var header: Data
    var box: Sealed
}

/// The Mac's side of one request. `replyKey` exists only for this request, so an answer works once.
public struct OutgoingRequest<P: HPKEDiffieHellmanPrivateKey & Sendable, M: KEMPrivateKey>: Sendable
where P.PublicKey == DevicePublicKey, M.PublicKey == MLKEM768.PublicKey {
    public let request: AccessRequest
    /// Each secret of the request once.
    let items: [VaultSecret]
    let bytes: Data
    let replyKey: HybridKey<P, M>

    public init(
        vault: Vault, secrets: [SecretUse], command: [String], directory: String,
        environment: [String: String] = [:], files: [FileFingerprint] = [], signing: SigningRequest? = nil, room: RoomRequest? = nil, macName: String, lifetime: TimeInterval,
        replyKey: HybridKey<P, M>, now: Date = .now
    ) throws {
        items = try secrets.map(\.name).reduce(into: []) { if !$0.contains($1) { $0.append($1) } }.map(vault.secret)
        // Without a lock for the iPhone, only this Mac can approve.
        let phone = vault.key(of: .phone)
        let keys = items.compactMap { item in phone.flatMap(item.lock).map { LockedKey(header: item.headerBytes, box: $0) } }
        request = AccessRequest(
            id: UUID(), createdAt: now, expiresAt: now + lifetime, macName: macName, secrets: secrets,
            command: command, directory: directory, environment: environment, files: files, signing: signing, room: room,
            keys: keys, replyKey: replyKey.publicKey)
        self.replyKey = replyKey
        try request.check(items.map(\.header))
        bytes = try JSONEncoder().encode(request)
    }

    /// Whether the iPhone could open every secret of this request.
    public var phoneCanApprove: Bool { request.keys.count == items.count }

    public func sealed<K: HPKEDiffieHellmanPrivateKey>(from macKey: K, to phone: PairedPhone) throws -> Sealed
    where K.PublicKey == DevicePublicKey {
        try Sealing.seal(
            bytes, to: phone.inbox, from: macKey, channel: phone.channel, for: .request,
            context: Data(request.id.uuidString.utf8))
    }

    private func open(_ keys: [Data]) throws -> [String: Data] {
        guard keys.count == items.count else { throw SealwaxError.protocolError }
        return try Dictionary(uniqueKeysWithValues: zip(items, keys).map { ($0.header.name, try $0.open(key: $1)) })
    }

    /// Returns the secrets by name after an approval on this Mac. `approvalKey` must already be unlocked with Touch ID.
    public func secrets<A, B>(approvedWith approvalKey: HybridKey<A, B>, now: Date = .now) throws -> [String: Data] {
        guard now < request.expiresAt else { throw SealwaxError.expired }
        return try open(items.map { try $0.key(with: approvalKey) })
    }

    /// Returns the secrets by name if the phone approved. Throws `denied` if it said no, or another error if the answer
    /// is forged.
    public func secrets(from answer: Answer, phone: PairedPhone, approvalKey: HybridPublicKey, now: Date = .now) throws -> [String: Data] {
        guard now < request.expiresAt else { throw SealwaxError.expired }
        let context = Data(SHA256.hash(data: bytes))
        switch answer {
        case .denied(let box):
            _ = try Sealing.open(
                box, with: replyKey, from: DevicePublicKey(x963Representation: phone.inboxKey), channel: phone.channel, for: .denial,
                context: context)
            throw SealwaxError.denied
        case .approved(let box):
            let keys = try Sealing.open(
                box, with: replyKey, from: DevicePublicKey(x963Representation: approvalKey.p256), channel: phone.channel, for: .approval,
                context: context)
            return try open(JSONDecoder().decode([Data].self, from: keys))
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
    private let channel: Data
    public var id: UUID { request.id }

    public init<P, M>(_ box: Sealed, id: UUID, inboxKey: HybridKey<P, M>, macKey: DevicePublicKey, channel: Data) throws {
        self.channel = channel
        bytes = try Sealing.open(box, with: inboxKey, from: macKey, channel: channel, for: .request, context: Data(id.uuidString.utf8))
        request = try JSONDecoder().decode(AccessRequest.self, from: bytes)
        // The keys must be for the secrets on screen and no others.
        let headers = try request.keys.map { try JSONDecoder().decode(SecretHeader.self, from: $0.header) }
        let names = headers.map(\.name)
        guard request.id == id, Set(names) == Set(request.secrets.map(\.name)), Set(names).count == names.count else {
            throw SealwaxError.protocolError
        }
        try request.check(headers)
    }

    /// Refuses an older version of a secret than this phone knows.
    public func check(against vault: Vault) throws {
        for key in request.keys {
            let header = try JSONDecoder().decode(SecretHeader.self, from: key.header)
            if let known = vault.records.first(where: { $0.id == header.id })?.header, known.revision > header.revision {
                throw SealwaxError.oldSecret(Visible.text(header.name))
            }
        }
    }

    /// `approvalKey` must already be unlocked with Face ID.
    public func approve<P, M>(with approvalKey: HybridKey<P, M>, now: Date = .now) throws -> Answer {
        guard now < request.expiresAt else { throw SealwaxError.expired }
        let keys = try request.keys.map { try VaultSecret.openLock($0.box, $0.header, with: approvalKey) }
        return .approved(try Sealing.seal(
            JSONEncoder().encode(keys), to: request.replyKey, from: approvalKey.p256, channel: channel, for: .approval,
            context: Data(SHA256.hash(data: bytes))))
    }

    public func deny<P, M>(with inboxKey: HybridKey<P, M>) throws -> Answer {
        .denied(try Sealing.seal(
            Data(), to: request.replyKey, from: inboxKey.p256, channel: channel, for: .denial,
            context: Data(SHA256.hash(data: bytes))))
    }
}

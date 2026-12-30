import CoreGraphics
import CryptoKit
import Foundation
import SealwaxKit

/// Holds the Mac's keys, asks the phone, and runs approved commands.
@MainActor @Observable
final class Broker {
    private(set) var phone: PairedPhone?
    private(set) var access: VaultItem?
    private(set) var offer: PairingOffer?
    private(set) var problem: String?
    private(set) var waiting: [AccessRequest] = []

    private let mailbox = Mailbox()
    private var identity: EnclaveKey?
    private var pairing = false
    static let lifetime: TimeInterval = 3600

    init() {
        do {
            identity = try EnclaveKey.background(named: "mac-identity")
            phone = try KeychainStore.read("phone").map { try JSONDecoder().decode(PairedPhone.self, from: $0) }
            access = try KeychainStore.read("1password").map { try JSONDecoder().decode(VaultItem.self, from: $0) }
            try Connection.listen { connection in
                guard let run = try? connection.receive(RunCommand.self) else { return }
                let task = Task { await self.handle(run, connection) }
                connection.waitForClose()
                task.cancel()
            }
        } catch { problem = error.localizedDescription }
        Log.write("started, locked=\(Log.locked)")
        if phone == nil { Task { await pair() } }
    }

    // MARK: Setup

    func pair() async {
        guard let identity, !pairing else { return }
        pairing = true
        defer { pairing = false }
        do {
            // A new iCloud container takes a while to become reachable.
            while true {
                do { try await mailbox.prepare(); break } catch {
                    if problem != error.localizedDescription { Log.write("iCloud: \(error)") }
                    problem = error.localizedDescription
                    try await Task.sleep(for: .seconds(5))
                }
            }
            Log.write("iCloud is ready")
            #if DEBUG
            do { try await mailbox.selfCheck { Log.write("self-check: \($0)") }; Log.write("iCloud check passed") } catch {
                Log.write("iCloud check failed: \(error)")
            }
            #endif
            let offer = PairingOffer(macKey: identity.publicKey)
            self.offer = offer
            defer { self.offer = nil }
            problem = nil
            let end = Date.now + 600
            while Date.now < end {
                if let box = try await mailbox.get(Sealed.self, .pairing, offer.id) {
                    let phone = try PairedPhone.open(box, offer: offer, macKey: identity)
                    try KeychainStore.write(JSONEncoder().encode(phone), "phone")
                    self.phone = phone
                    // The token was sealed to the previous phone, which must not keep its access.
                    access = nil
                    KeychainStore.delete("1password")
                    try? await mailbox.delete(.pairing, offer.id)
                    Log.write("paired")
                    return
                }
                try await Task.sleep(for: .seconds(2))
            }
            problem = "The pairing code expired."
        } catch { problem = error.localizedDescription }
    }

    /// Seals the 1Password token to the phone. From then on the Mac can't read it without an approval.
    func connect(token: String) {
        do {
            guard let phone else { throw SealwaxError.notPaired }
            let token = token.trimmingCharacters(in: .whitespacesAndNewlines)
            guard token.hasPrefix("ops_") else {
                problem = "A service account token starts with ops_."
                return
            }
            let item = try VaultItem(
                name: "1Password", secret: Data(token.utf8),
                approvalKey: DevicePublicKey(x963Representation: phone.approvalKey))
            try KeychainStore.write(JSONEncoder().encode(item), "1password")
            access = item
            problem = nil
            Log.write("1Password connected")
        } catch { problem = error.localizedDescription }
    }

    // MARK: Requests

    private func handle(_ run: RunCommand, _ connection: Connection) async {
        do {
            let code = try await perform(run, connection)
            try? connection.send(RunEvent.exit(code))
        } catch {
            Log.write("ended: \(error.localizedDescription)")
            try? connection.send(RunEvent.failed(error.localizedDescription))
        }
    }

    private func perform(_ run: RunCommand, _ connection: Connection) async throws -> Int32 {
        guard let phone, let identity else { throw SealwaxError.notPaired }
        guard let access else { throw SealwaxError.notConnected }
        guard run.reference.hasPrefix(OnePassword.vaultPrefix),
            run.reference.unicodeScalars.allSatisfy({ $0.value >= 32 && $0.value != 127 })
        else { throw SealwaxError.badReference(run.reference) }
        guard run.variable.wholeMatch(of: /[A-Za-z_][A-Za-z0-9_]*/) != nil, let name = run.command.first
        else { throw SealwaxError.protocolError }
        var command = run.command
        command[0] = try Runner.resolve(name, path: run.environment["PATH"], directory: run.directory)

        // Keeps macOS from slowing the app down while it waits.
        let activity = ProcessInfo.processInfo.beginActivity(
            options: .userInitiatedAllowingIdleSystemSleep, reason: "Waiting for approval")
        defer { ProcessInfo.processInfo.endActivity(activity) }

        let outgoing = try OutgoingRequest(
            item: access, reference: run.reference, variable: run.variable, command: command,
            directory: run.directory, macName: Host.current().localizedName ?? "Mac", lifetime: Self.lifetime,
            replyKey: EnclaveKey.background())
        let id = outgoing.request.id
        waiting.append(outgoing.request)
        defer {
            waiting.removeAll { $0.id == id }
            Task { [mailbox] in
                try? await mailbox.delete(.request, id)
                try? await mailbox.delete(.answer, id)
            }
        }
        try await mailbox.put(outgoing.sealed(from: identity, to: phone), .request, id)
        Log.write("asked \(id) locked=\(Log.locked)")
        try connection.send(RunEvent.status("waiting for approval on \(phone.name)"))

        let answer = try await answer(to: outgoing.request)
        let token = try outgoing.secret(from: answer, phone: phone)
        Log.write("approved \(id) locked=\(Log.locked) after \(Int(-outgoing.request.createdAt.timeIntervalSinceNow))s")
        try connection.send(RunEvent.status("approved"))
        try Task.checkCancellation()

        var environment = run.environment
        let variable = run.variable, reference = run.reference, directory = run.directory
        let approvedCommand = command
        let child = ChildProcess()
        let work = Task.detached {
            let secret = try OnePassword.read(reference, token: token)
            environment[variable] = String(decoding: secret, as: UTF8.self)
            let output = MaskedStream(secret: secret) { try? connection.send(RunEvent.output($0)) }
            let errors = MaskedStream(secret: secret) { try? connection.send(RunEvent.errorOutput($0)) }
            let code = try Runner.run(
                approvedCommand, directory: directory, environment: environment, output: output.add,
                errorOutput: errors.add, started: child.set)
            output.finish()
            errors.finish()
            Log.write("ran \(id) exit=\(code) locked=\(Log.locked)")
            return code
        }
        // Stopping the CLI stops the command too.
        return try await withTaskCancellationHandler { try await work.value } onCancel: { child.stop() }
    }

    /// Asks iCloud for the answer until it arrives. Network trouble only delays it.
    private func answer(to request: AccessRequest) async throws -> Answer {
        while Date.now < request.expiresAt {
            do {
                if let answer = try await mailbox.get(Answer.self, .answer, request.id) { return answer }
            } catch let error where !(error is CancellationError) {
                Log.write("retrying: \(error.localizedDescription)")
            }
            let age = -request.createdAt.timeIntervalSinceNow
            try await Task.sleep(for: .seconds(age < 600 ? 3 : 10))
        }
        throw SealwaxError.expired
    }
}

/// What happened and whether the Mac was locked. Never a secret.
enum Log {
    static let url = URL.applicationSupportDirectory.appending(path: "Sealwax/events.log")
    static var locked: Bool {
        (CGSessionCopyCurrentDictionary() as? [String: Any])?["CGSSessionScreenIsLocked"] as? Bool ?? false
    }
    static func write(_ text: String) {
        let line = Data("\(Date.now.ISO8601Format()) \(text)\n".utf8)
        if let file = try? FileHandle(forWritingTo: url) {
            _ = try? file.seekToEnd()
            try? file.write(contentsOf: line)
        } else {
            FileManager.default.createFile(atPath: url.path(percentEncoded: false), contents: line, attributes: [.posixPermissions: 0o600])
        }
    }
}

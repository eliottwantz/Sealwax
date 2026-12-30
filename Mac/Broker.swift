import CoreGraphics
import CryptoKit
import Foundation
import LocalAuthentication
import SealwaxKit

/// Holds the Mac's keys, asks the phone, and runs approved commands.
@MainActor @Observable
final class Broker {
    private(set) var phone: PairedPhone?
    private(set) var access: VaultItem?
    private(set) var offer: PairingOffer?
    private(set) var problem: String?
    private(set) var waiting: [AccessRequest] = [] {
        didSet { if waiting.isEmpty != oldValue.isEmpty { onWaitingChange(!waiting.isEmpty) } }
    }

    private let mailbox = Mailbox()
    private var identity: EnclaveKey?
    private var pairing = false
    private var local: [UUID: AsyncStream<Decision>.Continuation] = [:]
    /// Called when the first request arrives and when the last one ends.
    var onWaitingChange: (Bool) -> Void = { _ in }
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
        Task {
            if phone == nil { await pair() } else {
                do { try await mailbox.prepare(); Log.write("iCloud is ready") } catch {
                    Log.write("iCloud: \(error)")
                }
            }
        }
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

    /// Seals the 1Password token to the phone and to Touch ID. From then on the Mac can't read it without an approval.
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
                approvalKey: DevicePublicKey(x963Representation: phone.approvalKey),
                macApprovalKey: makeTouchIDKey())
            try KeychainStore.write(JSONEncoder().encode(item), "1password")
            access = item
            problem = nil
            Log.write("1Password connected")
        } catch { problem = error.localizedDescription }
    }

    /// Returns nil on a Mac without Touch ID, where only the phone approves.
    private func makeTouchIDKey() throws -> DevicePublicKey? {
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else { return nil }
        let key = try EnclaveKey.biometric()
        try KeychainStore.write(key.dataRepresentation, "mac-approval")
        return key.publicKey
    }

    // MARK: Approval on this Mac

    private enum Decision: Sendable {
        case phone(Answer)
        case touchID(EnclaveKey)
        case denied
    }

    func approve(_ request: AccessRequest) async {
        do {
            guard let saved = try KeychainStore.read("mac-approval") else { throw SealwaxError.noTouchID }
            // One Touch ID check covers this approval only.
            let context = LAContext()
            try await context.evaluateAccessControl(
                EnclaveKey.biometricAccess(), operation: .useKeyKeyExchange,
                localizedReason: "let one command use \(request.reference)")
            local[request.id]?.yield(
                .touchID(try EnclaveKey(dataRepresentation: saved, authenticationContext: context)))
            problem = nil
        } catch let error as LAError where [.userCancel, .systemCancel, .appCancel].contains(error.code) {
        } catch { problem = error.localizedDescription }
    }

    func deny(_ request: AccessRequest) { local[request.id]?.yield(.denied) }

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

        let approvedCommand = command, directory = run.directory
        let files = try await Task.detached { try FileFingerprint.of(approvedCommand, directory: directory) }.value
        let outgoing = try OutgoingRequest(
            item: access, reference: run.reference, variable: run.variable, command: command,
            directory: directory, files: files, macName: Host.current().localizedName ?? "Mac",
            lifetime: Self.lifetime, replyKey: EnclaveKey.background())
        let id = outgoing.request.id
        let token = try await token(for: outgoing, phone: phone, identity: identity, connection)
        try connection.send(RunEvent.status("approved"))
        try Task.checkCancellation()

        var environment = run.environment
        let variable = run.variable, reference = run.reference
        let child = ChildProcess()
        let work = Task.detached {
            let secret = try OnePassword.read(reference, token: token)
            environment[variable] = String(decoding: secret, as: UTF8.self)
            let output = MaskedStream(secret: secret) { try? connection.send(RunEvent.output($0)) }
            let errors = MaskedStream(secret: secret) { try? connection.send(RunEvent.errorOutput($0)) }
            // As late as possible. A change between this check and the start would still go unnoticed.
            for file in files { try file.check() }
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

    /// Asks both devices. The first answer wins, and the request disappears from both.
    private func token(
        for outgoing: OutgoingRequest<EnclaveKey>, phone: PairedPhone, identity: EnclaveKey, _ connection: Connection
    ) async throws -> Data {
        let request = outgoing.request, id = request.id
        let (decisions, continuation) = AsyncStream.makeStream(of: Decision.self)
        local[id] = continuation
        waiting.append(request)
        defer {
            local[id] = nil
            waiting.removeAll { $0.id == id }
            Task { [mailbox] in
                try? await mailbox.delete(.request, id)
                try? await mailbox.delete(.answer, id)
            }
        }
        Log.write("asked \(id) locked=\(Log.locked)")
        try connection.send(RunEvent.status("waiting for approval on \(phone.name) or this Mac"))
        let box = try outgoing.sealed(from: identity, to: phone)
        let decision = try await withThrowingTaskGroup(of: Decision?.self) { group in
            group.addTask {
                try await self.deliver(box, request)
                return .phone(try await self.answer(to: request))
            }
            group.addTask { for await decision in decisions { return decision }; return nil }
            defer { group.cancelAll() }
            guard let first = try await group.next(), let first else { throw CancellationError() }
            return first
        }
        let secret: Data
        let device: String
        switch decision {
        case .phone(let answer):
            do { (secret, device) = (try outgoing.secret(from: answer, phone: phone), phone.name) } catch {
                Log.write("not approved \(id) by \(phone.name)")
                throw error
            }
        case .touchID(let key): (secret, device) = (try outgoing.secret(approvedWith: key), "Touch ID")
        case .denied:
            Log.write("not approved \(id) on this Mac")
            throw SealwaxError.denied
        }
        Log.write("approved \(id) with \(device), locked=\(Log.locked), after \(Int(-request.createdAt.timeIntervalSinceNow))s")
        return secret
    }

    /// Without internet, Touch ID on this Mac still works.
    private func deliver(_ box: Sealed, _ request: AccessRequest) async throws {
        while Date.now < request.expiresAt {
            do { return try await mailbox.put(box, .request, request.id) } catch {
                try Task.checkCancellation()
                // The mailbox may be missing if iCloud was unreachable when the app started.
                try? await mailbox.prepare()
                // The first try may have arrived even though its reply was lost.
                if (try? await mailbox.get(Sealed.self, .request, request.id)) == box { return }
                Log.write("not delivered yet: \(error.localizedDescription)")
                try await Task.sleep(for: .seconds(5))
            }
        }
        throw SealwaxError.expired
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

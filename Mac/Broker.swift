import CloudKit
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
    /// An iPhone that answered the pairing code, until the user confirms that it's theirs.
    private(set) var candidate: (phone: PairedPhone, code: String)?
    private(set) var problem: String?
    private(set) var waiting: [AccessRequest] = [] {
        didSet { if waiting.isEmpty != oldValue.isEmpty { onWaitingChange(!waiting.isEmpty) } }
    }

    private let mailbox = Mailbox()
    private var identity: EnclaveKey?
    private var pairing = false
    /// Which device answered each running request.
    private var deciders: [UUID: String] = [:]
    private var askedPhone: Set<UUID> = []
    let history: History
    private var local: [UUID: AsyncStream<Decision>.Continuation] = [:]
    /// Called when the first request arrives and when the last one ends.
    var onWaitingChange: (Bool) -> Void = { _ in }
    /// Requests that are waiting and approved commands that are running.
    private var active = 0
    var isIdle: Bool { active == 0 }
    var onIdle: () -> Void = {}
    static let lifetime: TimeInterval = 3600
    /// How long someone at this Mac has to answer before the iPhone is asked too.
    static let headStart: TimeInterval = 10

    init() {
        #if DEBUG
        if let demo = Demo.current {
            history = History(demo: demo.history)
            phone = [.unpaired, .pairing, .confirm].contains(demo) ? nil : Demo.phone
            access = [.unpaired, .pairing, .confirm, .connect].contains(demo) ? nil : Demo.access
            offer = demo == .pairing ? PairingOffer(macKey: Demo.mac.publicKey) : nil
            candidate = demo == .confirm ? (Demo.phone, Demo.phone.confirmation(with: Demo.mac.publicKey)) : nil
            problem = demo.problem
            waiting = demo.requests.map(\.request)
            return
        }
        #endif
        history = History()
        SavedItem.deleteOld()
        do {
            identity = try EnclaveKey.background(named: SavedItem.macIdentity)
            phone = try KeychainStore.read(SavedItem.phone).map { try JSONDecoder().decode(PairedPhone.self, from: $0) }
            access = try KeychainStore.read(SavedItem.token).map { try JSONDecoder().decode(VaultItem.self, from: $0) }
            try Connection.listen { connection in
                guard let run = try? connection.receive(RunCommand.self) else { return }
                let task = Task { await self.handle(run, connection) }
                connection.waitForClose()
                task.cancel()
            }
        } catch { problem = error.localizedDescription }
        Log.write("started, locked=\(Log.locked)")
        Task {
            if phone == nil, access == nil { await pair() } else {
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
                    try? await mailbox.delete(.pairing, offer.id)
                    candidate = (phone, phone.confirmation(with: identity.publicKey))
                    return
                }
                try await Task.sleep(for: .seconds(2))
            }
            problem = "The pairing code expired."
        } catch { problem = error.localizedDescription }
    }

    /// Uses the iPhone that answered, or forgets it if its screen shows another code.
    func confirmPhone(_ matches: Bool) {
        guard let candidate else { return }
        self.candidate = nil
        guard matches else {
            problem = "That wasn't your iPhone, so it wasn't paired. Show a new code and scan it again."
            Log.write("pairing refused")
            return
        }
        do {
            try KeychainStore.write(JSONEncoder().encode(candidate.phone), SavedItem.phone)
            phone = candidate.phone
            // The token was sealed to the previous phone, which must not keep its access.
            access = nil
            KeychainStore.delete(SavedItem.token)
            Log.write("paired")
        } catch { problem = error.localizedDescription }
    }

    /// For a lost iPhone. Touch ID on this Mac keeps working.
    func removePhone() {
        // A request that is already out could still be approved by that phone.
        for request in waiting { deny(request) }
        KeychainStore.delete(SavedItem.phone)
        phone = nil
        if access?.opensWithTouchID != true { disconnect() }
        Log.write("iPhone removed")
    }

    /// Deletes the 1Password token from this Mac.
    func disconnect() {
        for request in waiting { deny(request) }
        KeychainStore.delete(SavedItem.token)
        KeychainStore.delete(SavedItem.macApproval)
        access = nil
        problem = nil
        Log.write("1Password disconnected")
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
                approvalKey: phone.approval,
                macApprovalKey: makeTouchIDKey())
            try KeychainStore.write(JSONEncoder().encode(item), SavedItem.token)
            access = item
            problem = nil
            Log.write("1Password connected")
        } catch { problem = error.localizedDescription }
    }

    /// Returns nil on a Mac without Touch ID, where only the phone approves.
    private func makeTouchIDKey() throws -> HybridPublicKey? {
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else { return nil }
        let key = try EnclaveKey.biometric()
        try KeychainStore.write(key.dataRepresentation, SavedItem.macApproval)
        return try EnclavePair(p256: key, mlkem: .saved()).publicKey
    }

    // MARK: Approval on this Mac

    private enum Decision: Sendable {
        case phone(Answer)
        case touchID(EnclavePair)
        case denied
    }

    func approve(_ request: AccessRequest) async {
        do {
            guard let saved = try KeychainStore.read(SavedItem.macApproval) else { throw SealwaxError.noTouchID }
            // One Touch ID check covers this approval only.
            let context = LAContext()
            try await context.evaluateAccessControl(
                EnclaveKey.biometricAccess(), operation: .useKeyKeyExchange,
                localizedReason: "use \(request.summary) for: \(request.shortCommand)")
            local[request.id]?.yield(
                .touchID(
                    try EnclavePair(
                        p256: EnclaveKey(dataRepresentation: saved, authenticationContext: context), mlkem: .saved())))
            problem = nil
        } catch let error as LAError where [.userCancel, .systemCancel, .appCancel].contains(error.code) {
        } catch { problem = error.localizedDescription }
    }

    func deny(_ request: AccessRequest) { local[request.id]?.yield(.denied) }

    // MARK: Requests

    private func handle(_ run: RunCommand, _ connection: Connection) async {
        active += 1
        defer {
            active -= 1
            if active == 0 { onIdle() }
        }
        do {
            let code = try await perform(run, connection)
            try? connection.send(RunEvent.exit(code))
        } catch {
            Log.write("ended: \(error.localizedDescription)")
            try? connection.send(RunEvent.failed(error.localizedDescription))
        }
    }

    private func perform(_ run: RunCommand, _ connection: Connection) async throws -> Int32 {
        guard let identity, let access else { throw SealwaxError.notConnected }
        guard phone != nil || access.opensWithTouchID else { throw SealwaxError.notPaired }
        try SecretUse.check(run.secrets)
        try SecretUse.check(run.environment, besides: run.secrets)
        guard let name = run.command.first else { throw SealwaxError.protocolError }
        var command = run.command
        command[0] = try Runner.resolve(name, path: run.searchPath, directory: run.directory)

        // Keeps macOS from slowing the app down while it waits.
        let activity = ProcessInfo.processInfo.beginActivity(
            options: .userInitiatedAllowingIdleSystemSleep, reason: "Waiting for approval")
        defer { ProcessInfo.processInfo.endActivity(activity) }

        let approvedCommand = command, directory = run.directory, added = run.environment
        let locked = try await Task.detached { 
            try LockedFiles(
                command: approvedCommand, directory: directory, environment: added, home: added["HOME"] ?? NSHomeDirectory())
        }.value
        let outgoing = try OutgoingRequest(
            item: access, secrets: run.secrets, command: command, directory: directory,
            environment: run.environment, files: locked.files,
            macName: Host.current().localizedName ?? "Mac", lifetime: Self.lifetime,
            replyKey: EnclavePair(p256: .background(), mlkem: .generate()))
        let request = outgoing.request
        var entry = HistoryEntry(
            id: request.id, date: request.createdAt, secrets: request.secrets, command: request.displayCommand,
            directory: directory, outcome: .failed)
        defer {
            entry.device = deciders.removeValue(forKey: request.id)
            history.add(entry)
        }
        do {
            let token = try await token(for: outgoing, phone: phone, identity: identity, connection)
            try connection.send(RunEvent.status("approved"))
            try Task.checkCancellation()
            let code = try await start(request, locked: locked, token: token, connection)
            (entry.outcome, entry.exitCode) = (Task.isCancelled ? .stopped : .ran, code)
            return code
        } catch {
            switch error {
            case SealwaxError.denied: entry.outcome = .denied
            case SealwaxError.expired: entry.outcome = .expired
            case is CancellationError: entry.outcome = .stopped
            default: entry.reason = error.localizedDescription
            }
            throw error
        }
    }

    private func start(
        _ request: AccessRequest, locked: LockedFiles, token: Data,
        _ connection: Connection
    ) async throws -> Int32 {
        let child = ChildProcess()
        let work = Task.detached {
            var environment = Runner.baseEnvironment.merging(request.environment) { $1 }
            let secrets = try SecretReader.read(request.secrets.map(\.reference), token: token)
            var input: Data?
            for (secret, value) in zip(request.secrets, secrets) {
                if let variable = secret.variable { environment[variable] = String(decoding: value, as: UTF8.self) } else { input = value }
            }
            let output = MaskedStream(secrets: secrets) { try? connection.send(RunEvent.output($0)) }
            let errors = MaskedStream(secrets: secrets) { try? connection.send(RunEvent.errorOutput($0)) }
            // As late as possible. A change between this check and the start would still go unnoticed.
            try locked.check()
            let code = try Runner.run(
                request.command, directory: request.directory, environment: environment, input: input, output: output.add,
                errorOutput: errors.add, started: child.set)
            output.finish()
            errors.finish()
            Log.write("ran \(request.id) exit=\(code) locked=\(Log.locked)")
            return code
        }
        // Stopping the CLI stops the command too.
        return try await withTaskCancellationHandler { try await work.value } onCancel: { child.stop() }
    }

    /// Asks both devices. The first answer wins, and the request disappears from both.
    private func token(
        for outgoing: OutgoingRequest<EnclaveKey, EnclaveMLKEM>, phone: PairedPhone?, identity: EnclaveKey, _ connection: Connection
    ) async throws -> Data {
        let request = outgoing.request, id = request.id
        var answeredByPhone = false
        let (decisions, continuation) = AsyncStream.makeStream(of: Decision.self)
        local[id] = continuation
        waiting.append(request)
        defer {
            local[id] = nil
            waiting.removeAll { $0.id == id }
            let phoneIsWaiting = askedPhone.remove(id) != nil && !answeredByPhone
            Task { [mailbox] in
                await Self.persist("delete the request") { try await mailbox.delete(.request, id) }
                // Before the rest, because a notification is still on the iPhone's screen.
                if phoneIsWaiting {
                    await Self.persist("tell the iPhone") { try await mailbox.markHandled(id) }
                    Log.write("told the iPhone \(id)")
                }
                await Self.persist("delete the answer") { try await mailbox.delete(.answer, id) }
                // Sending may have been cut off by the answer, and still have reached iCloud after the first delete.
                try? await Task.sleep(for: .seconds(5))
                await Self.persist("delete the request") { try await mailbox.delete(.request, id) }
                if phoneIsWaiting { await Self.persist("delete the mark") { try await mailbox.deleteHandledMark(id) } }
            }
        }
        Log.write("asked \(id) locked=\(Log.locked)")
        try connection.send(RunEvent.status("waiting for approval on \(phone.map { "\($0.name) or " } ?? "")this Mac"))
        let canWait = access?.opensWithTouchID == true
        let box = try phone.map { try outgoing.sealed(from: identity, to: $0) }
        let decision = try await withThrowingTaskGroup(of: Decision?.self) { group in
            group.addTask {
                if let box {
                    if canWait { try await self.giveHeadStart() }
                    await self.willAskPhone(id)
                    // At the same time, because the request can arrive and be answered before iCloud confirms it.
                    async let _: Void = self.deliver(box, request)
                    return .phone(try await self.answer(to: request))
                }
                try await Task.sleep(for: .seconds(Self.lifetime))
                throw SealwaxError.expired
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
            answeredByPhone = true
            guard let phone else { throw SealwaxError.notPaired }
            deciders[id] = phone.name
            do { (secret, device) = (try outgoing.secret(from: answer, phone: phone), phone.name) } catch {
                Log.write("not approved \(id) by \(phone.name)")
                throw error
            }
        case .touchID(let key):
            deciders[id] = "Touch ID"
            (secret, device) = (try outgoing.secret(approvedWith: key), "Touch ID")
        case .denied:
            deciders[id] = "this Mac"
            Log.write("not approved \(id) on this Mac")
            throw SealwaxError.denied
        }
        Log.write("approved \(id) with \(device), locked=\(Log.locked), after \(Int(-request.createdAt.timeIntervalSinceNow))s")
        return secret
    }

    /// A message left in iCloud would keep asking the iPhone, so a network failure is tried again for a few minutes.
    private static func persist(_ what: String, _ body: () async throws -> Void) async {
        for attempt in 1...20 {
            do { return try await body() } catch {
                Log.write("couldn't \(what), try \(attempt): \(error.localizedDescription)")
                try? await Task.sleep(for: .seconds(min(attempt * 3, 15)))
            }
        }
    }

    private func willAskPhone(_ id: UUID) {
        askedPhone.insert(id)
        Log.write("asking the iPhone \(id)")
    }

    /// Someone using this Mac will probably answer here, and then the iPhone needn't ring. Ends early if the Mac locks.
    private func giveHeadStart() async throws {
        let anyEvent = CGEventType(rawValue: ~0)!
        guard CGEventSource.secondsSinceLastEventType(.hidSystemState, eventType: anyEvent) < 60 else { return }
        let end = Date.now + Self.headStart
        while Date.now < end, !Log.locked { try await Task.sleep(for: .seconds(0.5)) }
    }

    /// Without internet, Touch ID on this Mac still works.
    private func deliver(_ box: Sealed, _ request: AccessRequest) async throws {
        while Date.now < request.expiresAt {
            do { return try await mailbox.put(box, .request, request.id) } catch {
                try Task.checkCancellation()
                // The mailbox may be missing if iCloud was unreachable when the app started.
                try? await mailbox.prepare()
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
    static let url = Identity.folder.appending(path: "events.log")
    static var locked: Bool {
        (CGSessionCopyCurrentDictionary() as? [String: Any])?["CGSSessionScreenIsLocked"] as? Bool ?? false
    }
    static func write(_ text: String) {
        let line = Data("\(Date.now.ISO8601Format()) \(text)\n".utf8)
        AppendOnlyFile.append(line, to: url)
    }
}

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
    let store: VaultStore
    var vault: Vault? { store.vault }
    var hasTouchID: Bool { vault?.key(of: .mac) != nil }
    private(set) var offer: PairingOffer?
    /// An iPhone that answered the pairing code, until the user confirms that it's theirs.
    private(set) var candidate: (phone: PairedPhone, code: String, offer: PairingOffer)?
    /// True while the vault of a new iPhone is on its way.
    private(set) var joining = false
    private(set) var problem: String?
    private(set) var waiting: [AccessRequest] = [] {
        didSet { if waiting.isEmpty != oldValue.isEmpty { onWaitingChange(!waiting.isEmpty) } }
    }

    let room = SealedRoom()
    private let mailbox = Mailbox()
    private var identity: EnclaveKey?
    private var setup: Task<Void, Never>?
    /// Which device answered each running request.
    private var deciders: [UUID: String] = [:]
    private var askedPhone: Set<UUID> = []
    let history: History
    private var outgoing: [UUID: OutgoingRequest<EnclaveKey, EnclaveMLKEM>] = [:]
    private var checks: [UUID: @Sendable () throws -> Void] = [:]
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
            phone = [.unpaired, .pairing, .confirm, .vault].contains(demo) ? nil : Demo.phone
            store = VaultStore(demo: demo == .vault ? nil : Demo.sampleVault, .mac)
            offer = demo == .pairing ? PairingOffer(macKey: Demo.mac.publicKey) : nil
            candidate = demo == .confirm ? (Demo.phone, Demo.phone.confirmation(with: Demo.mac.publicKey), PairingOffer(macKey: Demo.mac.publicKey)) : nil
            problem = demo.problem
            waiting = demo.requests.map(\.request)
            return
        }
        #endif
        history = History()
        SavedItem.deleteOld()
        do { store = try VaultStore(.mac) } catch {
            // Shown instead of a setup that would replace a vault that only can't be read now.
            store = VaultStore(demo: nil, .mac)
            problem = "The vault can't be read: \(error.localizedDescription)"
            return
        }
        do {
            identity = try EnclaveKey.background(named: SavedItem.macIdentity)
            phone = try KeychainStore.read(SavedItem.phone).map { try JSONDecoder().decode(PairedPhone.self, from: $0) }
            try Connection.listen { connection in
                guard let command = try? connection.receive(AppCommand.self) else { return }
                let task = Task { await self.handle(command, connection) }
                connection.waitForClose()
                task.cancel()
            }
        } catch { problem = error.localizedDescription }
        Log.write("started, locked=\(Log.locked)")
        Task {
            do { try await mailbox.prepare(); Log.write("iCloud is ready") } catch {
                Log.write("iCloud: \(error)")
            }
            // The iPhone's changes. A request looks too, if it asks for a secret that isn't here.
            while true {
                try? await store.sync()
                try? await Task.sleep(for: .seconds(60))
            }
        }
    }

    // MARK: Setup

    /// One step of pairing at a time. A new one ends the one before it.
    private func setUp(_ body: @escaping () async throws -> Void) async {
        setup?.cancel()
        await setup?.value
        let task = Task {
            do { try await body() } catch {
                if !Task.isCancelled { problem = error.localizedDescription }
            }
        }
        setup = task
        await task.value
    }

    func cancelPairing() {
        setup?.cancel()
        problem = nil
        Log.write("pairing cancelled")
    }

    func pair() async {
        guard let identity else { return }
        await setUp { [self] in
            // A new iCloud container takes a while to become reachable.
            while true {
                do { try await Mailbox.persist(for: .seconds(15)) { [mailbox] in try await mailbox.prepare() }; break } catch {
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
                if let box = try await Mailbox.persist({ [mailbox] in try await mailbox.get(Sealed.self, .pairing, offer.id) }) {
                    let phone = try PairedPhone.open(box, offer: offer, macKey: identity)
                    try? await mailbox.delete(.pairing, offer.id)
                    self.offer = nil
                    candidate = (phone, phone.confirmation(with: identity.publicKey), offer)
                    defer { if candidate?.offer.id == offer.id { candidate = nil } }
                    // Until the user answers, which cancels this.
                    while true {
                        try await mailbox.checkPairingCancelled(offer.id)
                        try await Task.sleep(for: .seconds(2))
                    }
                }
                try await Task.sleep(for: .seconds(2))
            }
            problem = "The pairing code expired."
        }
    }

    /// Whether the iPhone that answered has a vault that this Mac's would replace.
    var candidateHasOtherVault: Bool { candidate?.phone.vaultID != nil && vault != nil && candidate?.phone.vaultID != vault?.id }

    /// Uses the iPhone that answered, or forgets it if its screen shows another code. Only now does it get an answer.
    func confirmPhone(_ matches: Bool) async {
        guard let (phone, _, offer) = candidate, let identity else { return }
        candidate = nil
        guard matches else {
            problem = "That wasn't your iPhone, so it wasn't paired. Show a new code and scan it again."
            Log.write("pairing refused")
            setup?.cancel()
            try? await mailbox.cancelPairing(offer.id)
            return
        }
        guard vault != nil || phone.vaultID != nil else {
            problem = "That iPhone has no vault."
            setup?.cancel()
            try? await mailbox.cancelPairing(offer.id)
            return
        }
        joining = vault == nil
        defer { joining = false }
        await setUp { [self] in
            try await mailbox.checkPairingCancelled(offer.id)
            let mlkem = try EnclaveMLKEM.saved()
            let box = try Welcome(vault: vault, mlkemKey: mlkem.publicKey).sealed(for: offer, from: identity, to: phone)
            try await Mailbox.persist { [mailbox] in try await mailbox.put(box, .welcome, offer.id) }
            if vault == nil {
                try store.join(try await grant(for: offer, from: phone, macKey: EnclavePair(p256: identity, mlkem: mlkem)), key: makeTouchIDKey())
            }
            try KeychainStore.write(JSONEncoder().encode(phone), SavedItem.phone)
            self.phone = phone
            try store.change { try $0.setKey(phone.approval, of: .phone) }
            problem = nil
            Log.write("paired")
            // Otherwise the iPhone would be paired and still unable to approve.
            if phoneNeedsUnlock { await unlockForPhone() }
            // A vault from the iPhone opens here only after Face ID there.
            let end = Date.now + 90, phoneKey = try phone.approval
            while joining, Date.now < end {
                try? await store.sync()
                if vault?.missingLocks(openedBy: phoneKey).isEmpty == true { break }
                try await Task.sleep(for: .seconds(2))
            }
        }
    }

    /// The vault of the iPhone, which sends it as soon as it has the Mac's answer.
    private func grant(for offer: PairingOffer, from phone: PairedPhone, macKey: EnclavePair) async throws -> Vault {
        let end = Date.now + 120
        while Date.now < end {
            try await mailbox.checkPairingCancelled(offer.id)
            if let box = try? await mailbox.get(Sealed.self, .grant, offer.id) {
                try? await mailbox.delete(.grant, offer.id)
                return try Welcome.openGrant(box, offer: offer, macKey: macKey, phone: phone)
            }
            try await Task.sleep(for: .seconds(2))
        }
        throw SealwaxError.unreachable
    }

    /// For a lost iPhone. Touch ID on this Mac keeps working.
    func removePhone() {
        // A request that is already out could still be approved by that phone.
        for request in waiting { deny(request) }
        do {
            try store.removePhone()
            KeychainStore.delete(SavedItem.phone)
            phone = nil
            Log.write("iPhone removed")
        } catch { problem = error.localizedDescription }
    }

    // MARK: Vault

    func createVault(_ recovery: RecoveryKey) async throws {
        try await store.create(recovery: recovery, key: makeTouchIDKey())
        problem = nil
        Log.write("vault created")
    }

    func recoverVault(_ recovery: RecoveryKey) async throws {
        try await store.recover(with: recovery, deviceKey: makeTouchIDKey())
        problem = nil
        Log.write("vault recovered")
    }

    /// The iPhone can't approve everything until this Mac has opened the secrets for it once.
    var phoneNeedsUnlock: Bool { phone != nil && vault?.canUnlockMore(with: .mac) == true }

    /// Lets the iPhone open what this Mac can.
    func unlockForPhone() async {
        await attempt { try await self.unlock("let your iPhone open every secret") { key in try self.store.change { try $0.relock(with: key) } } }
    }

    /// For when macOS dropped the key because a fingerprint was added. The iPhone must then unlock every secret for it.
    func renewTouchID() async {
        await attempt {
            let key = try self.makeTouchIDKey()
            try self.store.change { $0.setKey(key, of: .mac) }
            Log.write("new Touch ID key")
        }
    }

    func unlock(_ reason: String, _ body: (EnclavePair) throws -> Void) async throws {
        try await DeviceUnlock.unlock(SavedItem.macApproval, reason: reason) { try body($0) }
    }

    private func attempt(_ body: () async throws -> Void) async {
        do {
            try await body()
            problem = nil
        } catch where DeviceUnlock.isCancel(error) {
        } catch { problem = error.localizedDescription }
    }

    /// Returns nil on a Mac without Touch ID, where only the phone approves.
    private func makeTouchIDKey() throws -> HybridPublicKey? {
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else { return nil }
        return try DeviceUnlock.makeKey(SavedItem.macApproval)
    }

    // MARK: Approval on this Mac

    private enum Decision: Sendable {
        case phone(Answer)
        case touchID([String: Data])
        case failed(any Error)
        case denied
    }

    func approve(_ request: AccessRequest) async {
        await attempt {
            try await DeviceUnlock.unlock(SavedItem.macApproval, reason: request.reason) { key in
                do { try await self.checkFiles(request.id) } catch {
                    self.local[request.id]?.yield(.failed(error))
                    return
                }
                // Opened while this Touch ID check is valid, and only for the request on screen.
                guard let outgoing = self.outgoing[request.id] else { throw SealwaxError.alreadyHandled }
                self.local[request.id]?.yield(.touchID(try outgoing.secrets(approvedWith: key)))
            }
        }
    }

    func deny(_ request: AccessRequest) { local[request.id]?.yield(.denied) }

    // MARK: Requests

    private func handle(_ command: AppCommand, _ connection: Connection) async {
        active += 1
        defer {
            active -= 1
            if active == 0 { onIdle() }
        }
        do {
            let code = switch command {
            case .run(let run): try await perform(run, connection)
            case .sign(let sign): try await self.sign(sign, connection)
            }
            try? connection.send(RunEvent.exit(code))
        } catch {
            Log.write("ended: \(error.localizedDescription)")
            try? connection.send(RunEvent.failed(error.localizedDescription))
        }
    }

    private func ready(for names: [String]) async throws -> Vault {
        guard vault != nil else { throw SealwaxError.notConnected }
        guard phone != nil || hasTouchID else { throw SealwaxError.notPaired }
        // It may have just been added on the iPhone.
        if names.contains(where: { (try? vault?.secret(named: $0)) == nil }) { try? await store.sync() }
        guard let vault else { throw SealwaxError.notConnected }
        return vault
    }

    private func perform(_ run: RunCommand, _ connection: Connection) async throws -> Int32 {
        try SecretUse.check(run.secrets)
        try SecretUse.check(run.environment, besides: run.secrets)
        let vault = try await ready(for: run.secrets.map(\.name))
        guard let name = run.command.first else { throw SealwaxError.protocolError }
        if let options = run.room { return try await perform(run, in: options, vault, connection) }
        var command = run.command
        command[0] = try Runner.resolve(name, path: run.searchPath, directory: run.directory)

        let approvedCommand = command, directory = run.directory, added = run.environment
        let locked = try await Task.detached {
            try LockedFiles(
                command: approvedCommand, directory: directory, environment: added, home: added["HOME"] ?? NSHomeDirectory())
        }.value
        let outgoing = try OutgoingRequest(
            vault: vault, secrets: run.secrets, command: command, directory: directory,
            environment: run.environment, files: locked.files, macName: Self.macName, lifetime: Self.lifetime, replyKey: Self.replyKey())
        checks[outgoing.request.id] = { try locked.check() }
        defer { checks[outgoing.request.id] = nil }
        return try await use(outgoing, connection) {
            try await self.start(outgoing.request, locked: locked, secrets: $0, connection)
        }
    }

    private func perform(_ run: RunCommand, in options: RunCommand.Room, _ vault: Vault, _ connection: Connection) async throws -> Int32 {
        try room.checkIsOn()
        guard run.environment["PATH"] == nil else {
            throw SealwaxError.badSecrets("The sealed room has its own PATH. Add --tool for each program that isn't part of macOS.")
        }
        let plan = try await Task.detached {
            try RoomPlan(
                command: run.command, directory: run.directory, searchPath: run.searchPath, files: options.files, tools: options.tools,
                results: options.results, sites: options.sites, variables: run.secrets.compactMap(\.variable))
        }.value
        let outgoing = try OutgoingRequest(
            vault: vault, secrets: run.secrets, command: plan.command, directory: run.directory, environment: run.environment,
            room: plan.request, macName: Self.macName, lifetime: Self.lifetime, replyKey: Self.replyKey())
        if !plan.missing.isEmpty {
            let names = plan.missing.map(Visible.argument).joined(separator: ", ")
            try connection.send(RunEvent.status("\(names) won't be in the sealed room. If the command reads it, stop this and add --file with its path from this folder."))
        }
        if let name = outgoing.request.exposed.first {
            try connection.send(RunEvent.status("if \(name.map { "$" + $0 } ?? "the secret") becomes an argument of a program, every program on this Mac can read it. Let the tool read it from standard input, its own variable, or a file that the command writes in $HOME."))
        }
        checks[outgoing.request.id] = { try plan.check() }
        defer { checks[outgoing.request.id] = nil }
        return try await use(outgoing, connection) { try await self.room.run(outgoing.request, plan, secrets: $0, connection) }
    }

    /// The key stays in this app. Only signatures leave it.
    private func sign(_ command: SignCommand, _ connection: Connection) async throws -> Int32 {
        let vault = try await ready(for: [command.key])
        let job = try await Task.detached { try SigningJob(paths: command.paths, input: command.input, format: command.format) }.value
        let outgoing = try OutgoingRequest(
            vault: vault, secrets: [SecretUse(variable: nil, name: command.key)], command: [], directory: command.directory,
            signing: job.request, macName: Self.macName, lifetime: Self.lifetime, replyKey: Self.replyKey())
        return try await use(outgoing, connection) { secrets in
            guard let key = secrets[command.key] else { throw SealwaxError.protocolError }
            try connection.send(RunEvent.output(try await Task.detached { try job.sign(with: key) }.value))
            Log.write("signed \(outgoing.request.id)")
            return 0
        }
    }

    private static var macName: String { Host.current().localizedName ?? "Mac" }
    private static func replyKey() throws -> EnclavePair { try EnclavePair(p256: .background(), mlkem: .generate()) }

    /// Waits for the approval, and hands over the secrets once. Every way it can end goes into the history.
    private func use(
        _ outgoing: OutgoingRequest<EnclaveKey, EnclaveMLKEM>, _ connection: Connection,
        _ body: ([String: Data]) async throws -> Int32
    ) async throws -> Int32 {
        guard let identity else { throw SealwaxError.notConnected }
        // Keeps macOS from slowing the app down while it waits.
        let activity = ProcessInfo.processInfo.beginActivity(
            options: .userInitiatedAllowingIdleSystemSleep, reason: "Waiting for approval")
        defer { ProcessInfo.processInfo.endActivity(activity) }
        let request = outgoing.request
        var entry = HistoryEntry(
            id: request.id, date: request.createdAt, secrets: request.secrets, command: request.displayCommand,
            directory: request.directory, outcome: .failed)
        defer {
            entry.device = deciders.removeValue(forKey: request.id)
            history.add(entry)
        }
        do {
            let secrets = try await secrets(for: outgoing, phone: phone, identity: identity, connection)
            try connection.send(RunEvent.status("approved"))
            try Task.checkCancellation()
            let code = try await body(secrets)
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

    /// Before a secret is opened. They are checked once more right before the command starts, in the room on its own copies.
    private func checkFiles(_ id: UUID) async throws {
        guard let check = checks[id] else { return }
        try await Task.detached { try check() }.value
    }

    private func start(
        _ request: AccessRequest, locked: LockedFiles, secrets: [String: Data],
        _ connection: Connection
    ) async throws -> Int32 {
        let child = ChildProcess()
        let work = Task.detached {
            var environment = Runner.baseEnvironment.merging(request.environment) { $1 }
            var input: Data?
            for secret in request.secrets {
                guard let value = secrets[secret.name] else { throw SealwaxError.protocolError }
                if let variable = secret.variable { environment[variable] = String(decoding: value, as: UTF8.self) } else { input = value }
            }
            let output = MaskedStream(secrets: Array(secrets.values)) { try? connection.send(RunEvent.output($0)) }
            let errors = MaskedStream(secrets: Array(secrets.values)) { try? connection.send(RunEvent.errorOutput($0)) }
            // As late as possible. A change between this check and the start would still go unnoticed.
            try locked.check()
            let code = try Runner.run(
                request.command, directory: request.directory, environment: environment, input: input, output: output.add,
                errorOutput: errors.add, child: child)
            output.finish()
            errors.finish()
            Log.write("ran \(request.id) exit=\(code) locked=\(Log.locked)")
            return code
        }
        // Stopping the CLI stops the command too.
        return try await withTaskCancellationHandler { try await work.value } onCancel: { child.stop() }
    }

    /// Asks both devices. The first answer wins, and the request disappears from both.
    private func secrets(
        for outgoing: OutgoingRequest<EnclaveKey, EnclaveMLKEM>, phone: PairedPhone?, identity: EnclaveKey, _ connection: Connection
    ) async throws -> [String: Data] {
        let request = outgoing.request, id = request.id
        var answeredByPhone = false
        let (decisions, continuation) = AsyncStream.makeStream(of: Decision.self)
        local[id] = continuation
        self.outgoing[id] = outgoing
        waiting.append(request)
        defer {
            local[id] = nil
            self.outgoing[id] = nil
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
        try connection.send(RunEvent.status("waiting for approval on \(phone.flatMap { outgoing.phoneCanApprove ? "\($0.name) or " : nil } ?? "")this Mac"))
        let canWait = hasTouchID
        let box = try phone.flatMap { outgoing.phoneCanApprove ? try outgoing.sealed(from: identity, to: $0) : nil }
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
        let secrets: [String: Data]
        let device: String
        switch decision {
        case .phone(let answer):
            answeredByPhone = true
            guard let phone, let key = vault?.key(of: .phone) else { throw SealwaxError.notPaired }
            deciders[id] = phone.name
            try await checkFiles(id)
            do { (secrets, device) = (try outgoing.secrets(from: answer, phone: phone, approvalKey: key), phone.name) } catch {
                Log.write("not approved \(id) by \(phone.name)")
                throw error
            }
        case .touchID(let opened):
            deciders[id] = "Touch ID"
            (secrets, device) = (opened, "Touch ID")
        case .failed(let error): throw error
        case .denied:
            deciders[id] = "this Mac"
            Log.write("not approved \(id) on this Mac")
            throw SealwaxError.denied
        }
        Log.write("approved \(id) with \(device), locked=\(Log.locked), after \(Int(-request.createdAt.timeIntervalSinceNow))s")
        return secrets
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
            do {
                try await mailbox.put(box, .request, request.id)
                Log.write("iCloud has \(request.id)")
                return
            } catch {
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

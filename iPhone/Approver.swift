import CryptoKit
import LocalAuthentication
import SealwaxKit
import SwiftUI
import UserNotifications

@MainActor @Observable
final class Approver {
    private(set) var macKey: DevicePublicKey?
    private(set) var requests: [IncomingRequest] = []
    private(set) var busy = false
    /// The request being answered, so that its own button shows the progress.
    private(set) var answering: Answering?
    /// Shown for a moment after an answer went out.
    private(set) var lastAnswer: Answering?
    /// False until the first look in iCloud, when "nothing to approve" could still be wrong.
    private(set) var hasLoaded = false
    /// What is wrong right now. The next successful refresh clears it.
    var problem: String?
    /// Why the last thing the user did failed. Stays until they close it.
    var failure: String?
    /// The number to compare with the Mac's, while the Mac hasn't confirmed it.
    private(set) var pairingCode: String?
    let store: VaultStore
    private var channel: Data?
    private var pairing: Task<Void, any Error>?
    private var lastSync = ContinuousClock.now - .seconds(60)
    private let mailbox = Mailbox()
    /// The Mac needs a few seconds to remove an answered request, which must not come back on screen meanwhile.
    private var answered: Set<UUID> = []
    private var isSubscribed = false
    private var givesVault = false

    struct Answering: Equatable {
        let id: UUID
        let approved: Bool
    }

    init() {
        #if DEBUG
        if let demo = Demo.current {
            macKey = demo.macKey
            store = VaultStore(demo: demo.macKey == nil ? nil : Demo.sampleVault, .phone)
            requests = demo.requests
            problem = demo.problem
            hasLoaded = demo != .loading
            return
        }
        #endif
        SavedItem.deleteOld()
        do { store = try VaultStore(.phone) } catch {
            store = VaultStore(demo: nil, .phone)
            problem = "The vault can't be read: \(error.localizedDescription)"
            return
        }
        do {
            channel = try KeychainStore.read(SavedItem.channel)
            macKey = try KeychainStore.read(SavedItem.mac).map { try DevicePublicKey(x963Representation: $0) }
        } catch { problem = error.localizedDescription }
    }

    /// Changes nothing until the user has confirmed the number on the Mac.
    func pair(with text: String) async {
        await work {
            let offer = try PairingOffer(text: text)
            let inbox = try EnclaveKey.background(named: SavedItem.inbox)
            let mlkem = try EnclaveMLKEM.saved()
            // A new Mac gets this iPhone's vault, which only the key of today opens.
            let saved = store.vault == nil ? nil : try KeychainStore.read(SavedItem.approval)
            let approval = try saved.map { try EnclaveKey(dataRepresentation: $0) } ?? .biometric()
            let phone = PairedPhone(
                name: UIDevice.current.name, inboxKey: inbox.publicKey, approvalKey: approval.publicKey,
                mlkemKey: mlkem.publicKey, vaultID: store.vault?.id)
            let box = try phone.sealed(for: offer)
            try await Mailbox.persist(for: .seconds(30)) { [mailbox] in
                try await mailbox.prepare()
                try await mailbox.put(box, .pairing, offer.id)
            }
            let macKey = try DevicePublicKey(x963Representation: offer.macKey)
            let waiting = Task { try await self.finishPairing(offer, phone, approval, EnclavePair(p256: inbox, mlkem: mlkem), macKey) }
            self.pairing = waiting
            self.pairingCode = phone.confirmation(with: macKey)
        }
        guard let pairing else { return }
        do { try await pairing.value } catch {
            if pairing.isCancelled {
                // The Mac is waiting for this iPhone.
                if let id = try? PairingOffer(text: text).id { Task { try? await Mailbox.persist { [mailbox] in try await mailbox.cancelPairing(id) } } }
            } else { failure = error.localizedDescription }
        }
        self.pairing = nil
        pairingCode = nil
        if givesVault {
            givesVault = false
            await openForNewMac()
        }
    }

    /// A Mac that took this iPhone's vault sends its key through iCloud, and can open nothing until this is done.
    private func openForNewMac() async {
        let end = Date.now + 60
        while Date.now < end {
            try? await store.sync()
            if store.vault?.canUnlockMore(with: .phone) == true { return await unlockForMac() }
            try? await Task.sleep(for: .seconds(2))
        }
    }

    func cancelPairing() { pairing?.cancel() }

    private func finishPairing(
        _ offer: PairingOffer, _ phone: PairedPhone, _ approval: EnclaveKey, _ inbox: EnclavePair, _ macKey: DevicePublicKey
    ) async throws {
        let end = Date.now + 600
        var box: Sealed?
        while box == nil {
            try Task.checkCancellation()
            guard Date.now < end else { throw SealwaxError.expired }
            try await Task.sleep(for: .seconds(2))
            try await mailbox.checkPairingCancelled(offer.id)
            box = try? await mailbox.get(Sealed.self, .welcome, offer.id)
        }
        // From here on it's too late to cancel, because the Mac takes this iPhone as paired.
        try Task.checkCancellation()
        pairingCode = nil
        let welcome = try Welcome.open(box!, offer: offer, inboxKey: inbox, channel: phone.channel)
        if welcome.vault == nil {
            guard let vault = store.vault else { throw SealwaxError.notConnected }
            let grant = try welcome.grant(vault, for: offer, from: inbox, channel: phone.channel)
            try await Mailbox.persist { [mailbox] in try await mailbox.put(grant, .grant, offer.id) }
            givesVault = true
        }
        try KeychainStore.write(approval.dataRepresentation, SavedItem.approval)
        try KeychainStore.write(phone.channel, SavedItem.channel)
        if let vault = welcome.vault { try store.join(vault, key: phone.approval) }
        try KeychainStore.write(offer.macKey, SavedItem.mac)
        channel = phone.channel
        self.macKey = macKey
        try? await mailbox.delete(.welcome, offer.id)
        _ = try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])
        try await mailbox.subscribe()
    }

    // MARK: Vault

    func unlock(_ reason: String, _ body: (EnclavePair) throws -> Void) async throws {
        try await DeviceUnlock.unlock(SavedItem.approval, reason: reason) { try body($0) }
    }

    /// Lets the Mac open what this iPhone can.
    func unlockForMac() async {
        await work {
            try await self.unlock("Let your Mac open every secret") { key in try self.store.change { try $0.relock(with: key) } }
        }
    }

    /// For when iOS dropped the key because Face ID was changed. The Mac must then unlock every secret for it.
    func renewFaceID() async {
        await work {
            let key = try DeviceUnlock.makeKey(SavedItem.approval)
            try self.store.change { $0.setKey(key, of: .phone) }
        }
    }

    func refresh() async {
        #if DEBUG
        if Demo.current != nil { return }
        #endif
        guard let macKey, let channel else { return }
        do {
            // The pairing outlives a deleted app, but the permission doesn't. Asks only if there's no answer yet.
            if UIApplication.shared.applicationState == .active {
                Task { try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) }
            }
            // Repairs notifications if iCloud lost them, or after a move to another iCloud environment.
            // Not before the requests, which someone is waiting for.
            if !isSubscribed {
                isSubscribed = true
                Task {
                    do {
                        try await mailbox.prepare()
                        try await mailbox.subscribe()
                    } catch { isSubscribed = false }
                }
            }
            let inbox = try EnclavePair(p256: .background(named: SavedItem.inbox), mlkem: .saved())
            // Before the requests, so that a notification for a brand-new one is never taken for an old one.
            let shown = await shownNotifications()
            let waiting = try await mailbox.requests()
            removeNotifications(shown, except: Set(waiting.map(\.id)))
            requests = waiting
                .compactMap { try? IncomingRequest($0.box, id: $0.id, inboxKey: inbox, macKey: macKey, channel: channel) }
                .filter { $0.request.expiresAt > .now && !answered.contains($0.id) }
                .sorted { $0.request.createdAt < $1.request.createdAt }
            problem = nil
            hasLoaded = true
            // After the requests, which someone is waiting for.
            if ContinuousClock.now - lastSync > .seconds(20) {
                lastSync = .now
                Task {
                    do { try await store.sync() } catch SealwaxError.otherVault { problem = SealwaxError.otherVault.errorDescription } catch {}
                }
            }
        } catch is CancellationError {
        } catch { problem = error.localizedDescription }
    }

    /// Notification identifiers with the request each is about.
    private func shownNotifications() async -> [String: UUID?] {
        await UNUserNotificationCenter.current().deliveredNotifications().reduce(into: [:]) {
            $0.updateValue(Mailbox.subject(of: $1.request.content.userInfo)?.request, forKey: $1.request.identifier)
        }
    }

    /// Also removes one that names no request, unless something is waiting that it could be about.
    private func removeNotifications(_ shown: [String: UUID?], except waiting: Set<UUID>) {
        let old = shown.filter { $0.value.map { !waiting.contains($0) } ?? waiting.isEmpty }.map(\.key)
        if !old.isEmpty { UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: old) }
    }

    func approve(_ incoming: IncomingRequest) async {
        await answer(incoming, approved: true) {
            if let vault = self.store.vault { try incoming.check(against: vault) }
            // Asked while Face ID is on screen, so that a dead connection is replaced before the answer needs it.
            async let stillWaiting = self.isStillWaiting(incoming.id)
            let answer = try await DeviceUnlock.unlock(
                SavedItem.approval, reason: incoming.request.reason.prefix(1).uppercased() + incoming.request.reason.dropFirst()
            ) { try incoming.approve(with: $0) }
            try await self.send(answer, to: incoming, if: stillWaiting)
        }
    }

    func deny(_ incoming: IncomingRequest) async {
        await answer(incoming, approved: false) {
            let inbox = try EnclavePair(p256: .background(named: SavedItem.inbox), mlkem: .saved())
            try await self.send(incoming.deny(with: inbox), to: incoming, if: self.isStillWaiting(incoming.id))
        }
    }

    private func answer(_ incoming: IncomingRequest, approved: Bool, _ send: () async throws -> Void) async {
        await work {
            let answer = Answering(id: incoming.id, approved: approved)
            self.answering = answer
            defer { self.answering = nil }
            #if DEBUG
            if Demo.current != nil { try await Task.sleep(for: .seconds(1)) } else { try await send() }
            #else
            try await send()
            #endif
            self.answered.insert(incoming.id)
            self.requests.removeAll { $0.id == incoming.id }
            self.lastAnswer = answer
            Task {
                try? await Task.sleep(for: .seconds(1.6))
                if self.lastAnswer == answer { self.lastAnswer = nil }
            }
        }
    }

    /// The Mac removes a request as soon as either device has answered it.
    private func isStillWaiting(_ id: UUID) async throws -> Bool {
        let mailbox = mailbox
        return try await Mailbox.persist { try await mailbox.get(Sealed.self, .request, id) != nil }
    }

    /// Sends the same sealed answer until it arrives, because the user already said yes or no.
    private func send(_ answer: Answer, to incoming: IncomingRequest, if stillWaiting: Bool) async throws {
        guard stillWaiting else {
            requests.removeAll { $0.id == incoming.id }
            throw SealwaxError.alreadyHandled
        }
        let mailbox = mailbox
        try await Mailbox.persist { try await mailbox.put(answer, .answer, incoming.id) }
    }

    private func work(_ body: () async throws -> Void) async {
        guard !busy else { return }
        busy = true
        // Gives an answer some time to go out after the user leaves the app.
        var background = UIBackgroundTaskIdentifier.invalid
        func endBackground() {
            UIApplication.shared.endBackgroundTask(background)
            background = .invalid
        }
        background = UIApplication.shared.beginBackgroundTask { endBackground() }
        defer {
            busy = false
            endBackground()
        }
        do {
            try await body()
        } catch let error as LAError where error.code == .userCancel {
        } catch { failure = error.localizedDescription }
    }
}

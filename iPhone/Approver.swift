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
    private let mailbox = Mailbox()
    /// The Mac needs a few seconds to remove an answered request, which must not come back on screen meanwhile.
    private var answered: Set<UUID> = []
    private var isSubscribed = false
    private var isCleaningUp = false

    struct Answering: Equatable {
        let id: UUID
        let approved: Bool
    }

    init() {
        #if DEBUG
        if let demo = Demo.current {
            macKey = demo.macKey
            requests = demo.requests
            problem = demo.problem
            hasLoaded = demo != .loading
            return
        }
        #endif
        SavedItem.deleteOld()
        do {
            macKey = try KeychainStore.read(SavedItem.mac).map { try DevicePublicKey(x963Representation: $0) }
        } catch { problem = error.localizedDescription }
    }

    func pair(with text: String) async {
        await work {
            let offer = try PairingOffer(text: text)
            let inbox = try EnclaveKey.background(named: SavedItem.inbox)
            let approval = try EnclaveKey.biometric()
            try KeychainStore.write(approval.dataRepresentation, SavedItem.approval)
            let phone = PairedPhone(
                name: UIDevice.current.name, inboxKey: inbox.publicKey, approvalKey: approval.publicKey,
                mlkemKey: try EnclaveMLKEM.saved().publicKey)
            try await self.mailbox.prepare()
            try await self.mailbox.put(phone.sealed(for: offer), .pairing, offer.id)
            _ = try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])
            try await self.mailbox.subscribe()
            try KeychainStore.write(offer.macKey, SavedItem.mac)
            self.macKey = try DevicePublicKey(x963Representation: offer.macKey)
        }
    }

    func refresh() async {
        #if DEBUG
        if Demo.current != nil { return }
        #endif
        guard let macKey else { return }
        do {
            // Repairs notifications if iCloud lost them, or after a move to another iCloud environment.
            if !isSubscribed {
                try await mailbox.prepare()
                try await mailbox.subscribe()
                isSubscribed = true
            }
            let inbox = try EnclavePair(p256: .background(named: SavedItem.inbox), mlkem: .saved())
            // Before the requests, so that a notification for a brand-new one is never taken for an old one.
            let shown = await shownNotifications()
            let waiting = try await mailbox.requests()
            removeNotifications(shown, except: Set(waiting.map(\.id)))
            requests = waiting
                .compactMap { try? IncomingRequest($0.box, id: $0.id, inboxKey: inbox, macKey: macKey) }
                .filter { $0.request.expiresAt > .now && !answered.contains($0.id) }
                .sorted { $0.request.createdAt < $1.request.createdAt }
            problem = nil
            hasLoaded = true
        } catch is CancellationError {
        } catch { problem = error.localizedDescription }
    }

    /// iCloud woke the app in the background. Removes notifications about requests that the Mac has answered, and
    /// keeps looking for most of the 30 seconds iOS allows, because an answer often comes right after the request.
    func cleanUpNotifications() async {
        guard macKey != nil, !isCleaningUp else { return }
        isCleaningUp = true
        defer { isCleaningUp = false }
        let end = Date.now + 20
        repeat {
            let shown = await shownNotifications()
            guard let waiting = try? await mailbox.requests() else { return }
            removeNotifications(shown, except: Set(waiting.map(\.id)))
            if waiting.isEmpty { return }
            try? await Task.sleep(for: .seconds(3))
        } while Date.now < end
    }

    /// Notification identifiers with the request each is about.
    private func shownNotifications() async -> [String: UUID] {
        await UNUserNotificationCenter.current().deliveredNotifications().reduce(into: [:]) {
            $0[$1.request.identifier] = Mailbox.requestID(from: $1.request.content.userInfo)
        }
    }

    private func removeNotifications(_ shown: [String: UUID], except waiting: Set<UUID>) {
        let old = shown.filter { !waiting.contains($0.value) }.map(\.key)
        if !old.isEmpty { UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: old) }
    }

    func approve(_ incoming: IncomingRequest) async {
        await answer(incoming, approved: true) {
            guard let saved = try KeychainStore.read(SavedItem.approval) else { throw SealwaxError.notPaired }
            // One Face ID check covers this approval only: the context is thrown away afterwards.
            let context = LAContext()
            defer { context.invalidate() }
            try await context.evaluateAccessControl(
                EnclaveKey.biometricAccess(), operation: .useKeyKeyExchange,
                localizedReason: "Let one command use \(incoming.request.summary)")
            let key = try EnclavePair(
                p256: EnclaveKey(dataRepresentation: saved, authenticationContext: context), mlkem: .saved())
            try await self.checkStillWaiting(incoming)
            try await self.mailbox.put(incoming.approve(with: key), .answer, incoming.id)
        }
    }

    func deny(_ incoming: IncomingRequest) async {
        await answer(incoming, approved: false) {
            let inbox = try EnclavePair(p256: .background(named: SavedItem.inbox), mlkem: .saved())
            try await self.checkStillWaiting(incoming)
            try await self.mailbox.put(incoming.deny(with: inbox), .answer, incoming.id)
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
    private func checkStillWaiting(_ incoming: IncomingRequest) async throws {
        guard try await mailbox.get(Sealed.self, .request, incoming.id) != nil else {
            requests.removeAll { $0.id == incoming.id }
            throw SealwaxError.alreadyHandled
        }
    }

    private func work(_ body: () async throws -> Void) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            try await body()
        } catch let error as LAError where error.code == .userCancel {
        } catch { failure = error.localizedDescription }
    }
}

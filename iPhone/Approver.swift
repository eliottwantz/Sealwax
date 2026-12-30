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
    var problem: String?
    private let mailbox = Mailbox()
    private var isSubscribed = false

    init() {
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
            try await self.mailbox.subscribeToRequests()
            try KeychainStore.write(offer.macKey, SavedItem.mac)
            self.macKey = try DevicePublicKey(x963Representation: offer.macKey)
        }
    }

    func refresh() async {
        guard let macKey else { return }
        do {
            // Repairs notifications if iCloud lost them, or after a move to another iCloud environment.
            if !isSubscribed {
                try await mailbox.prepare()
                try await mailbox.subscribeToRequests()
                isSubscribed = true
            }
            let inbox = try EnclavePair(p256: .background(named: SavedItem.inbox), mlkem: .saved())
            requests = try await mailbox.requests()
                .compactMap { try? IncomingRequest($0.box, id: $0.id, inboxKey: inbox, macKey: macKey) }
                .filter { $0.request.expiresAt > .now }
                .sorted { $0.request.createdAt < $1.request.createdAt }
            // Answered requests shouldn't stay on the lock screen.
            if requests.isEmpty { UNUserNotificationCenter.current().removeAllDeliveredNotifications() }
            problem = nil
        } catch { problem = error.localizedDescription }
    }

    func approve(_ incoming: IncomingRequest) async {
        await work {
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
            self.requests.removeAll { $0.id == incoming.id }
        }
    }

    func deny(_ incoming: IncomingRequest) async {
        await work {
            let inbox = try EnclavePair(p256: .background(named: SavedItem.inbox), mlkem: .saved())
            try await self.checkStillWaiting(incoming)
            try await self.mailbox.put(incoming.deny(with: inbox), .answer, incoming.id)
            self.requests.removeAll { $0.id == incoming.id }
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
            problem = nil
        } catch let error as LAError where error.code == .userCancel {
        } catch { problem = error.localizedDescription }
    }
}

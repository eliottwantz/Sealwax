import CryptoKit
import SealwaxKit
import UserNotifications

/// Replaces "Your Mac wants to use a secret." with the request, decrypted on this iPhone.
/// If anything fails or takes too long, the fixed text stays and the subtitle says why.
final class NotificationService: UNNotificationServiceExtension {
    private var delivery: Delivery?

    override func didReceive(
        _ request: UNNotificationRequest, withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void
    ) {
        let delivery = Delivery(original: request.content, handler: contentHandler)
        self.delivery = delivery
        guard let id = Mailbox.requestID(from: request.content.userInfo) else {
            return delivery.finish(.failure(Problem("no request in the notification")))
        }
        Task {
            do { delivery.finish(.success(try await Self.open(id))) } catch { delivery.finish(.failure(error)) }
        }
    }

    override func serviceExtensionTimeWillExpire() { delivery?.finish(.failure(Problem("iCloud took too long"))) }

    private static func open(_ id: UUID) async throws -> AccessRequest {
        guard let mac = try KeychainStore.read(SavedItem.mac), let inbox = try KeychainStore.read(SavedItem.inbox)
        else { throw Problem("the keys weren't found") }
        guard let box = try await Mailbox().get(Sealed.self, .request, id)
        else { throw SealwaxError.alreadyHandled }
        return try IncomingRequest(
            box, id: id, inboxKey: EnclavePair(p256: EnclaveKey(dataRepresentation: inbox), mlkem: .saved()),
            macKey: DevicePublicKey(x963Representation: mac)
        ).request
    }
}

private struct Problem: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

/// Hands the notification over exactly once, from whichever thread gets there first.
private final class Delivery: @unchecked Sendable {
    private let lock = NSLock()
    private let original: UNNotificationContent
    private var handler: ((UNNotificationContent) -> Void)?

    init(original: UNNotificationContent, handler: @escaping (UNNotificationContent) -> Void) {
        self.original = original
        self.handler = handler
    }

    func finish(_ result: Result<AccessRequest, any Error>) {
        lock.lock()
        let handler = self.handler
        self.handler = nil
        lock.unlock()
        guard let handler else { return }
        guard let content = original.mutableCopy() as? UNMutableNotificationContent else { return handler(original) }
        switch result {
        case .success(let request):
            // The name gets its own line, because a title is cut off after a few words.
            content.title = request.secrets.count == 1 ? "Use a secret?" : "Use \(request.secrets.count) secrets?"
            content.subtitle = request.secrets.map(\.name).joined(separator: ", ")
            content.body = request.displayCommand
        case .failure(SealwaxError.alreadyHandled):
            // It can't be dropped here, but it can stay silent and dark.
            content.title = "Already answered"
            content.body = "Your Mac doesn't need you for this one."
            content.sound = nil
            content.interruptionLevel = .passive
        case .failure(let error):
            content.subtitle = "No details: \(error.localizedDescription)"
        }
        handler(content)
    }
}

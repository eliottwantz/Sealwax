import CryptoKit
import SealwaxKit
import UserNotifications

/// Replaces "Your Mac wants to use a secret." with the request, decrypted on this iPhone.
/// If anything fails or takes too long, the fixed text stays.
final class NotificationService: UNNotificationServiceExtension {
    private var delivery: Delivery?

    override func didReceive(
        _ request: UNNotificationRequest, withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void
    ) {
        let delivery = Delivery(original: request.content, handler: contentHandler)
        self.delivery = delivery
        guard let id = Mailbox.requestID(from: request.content.userInfo) else { return delivery.finish(nil) }
        Task { delivery.finish(try? await Self.open(id)) }
    }

    override func serviceExtensionTimeWillExpire() { delivery?.finish(nil) }

    private static func open(_ id: UUID) async throws -> AccessRequest {
        guard let mac = try KeychainStore.read("mac"), let inbox = try KeychainStore.read("inbox"),
            let box = try await Mailbox().get(Sealed.self, .request, id)
        else { throw SealwaxError.notPaired }
        return try IncomingRequest(
            box, id: id, inboxKey: EnclaveKey(dataRepresentation: inbox),
            macKey: DevicePublicKey(x963Representation: mac)
        ).request
    }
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

    func finish(_ request: AccessRequest?) {
        lock.lock()
        let handler = self.handler
        self.handler = nil
        lock.unlock()
        guard let handler else { return }
        guard let request, let content = original.mutableCopy() as? UNMutableNotificationContent else {
            return handler(original)
        }
        content.title = "Use \(request.summary)?"
        let names = request.secrets.count > 1 ? request.secrets.map(\.name).joined(separator: ", ") + "\n" : ""
        content.body = names + request.displayCommand
        handler(content)
    }
}

import CloudKit
import Foundation

/// Carries sealed messages between the devices through the user's private iCloud database.
public struct Mailbox: Sendable {
    public enum Kind: String, Sendable { case pairing, request, answer }

    public static let shownRequestKey = "sealwax-request"
    static let recordType = "Message"
    /// Changes whenever the subscription does, because a saved one is never updated.
    static let subscriptionID = "requests-2"
    let container = CKContainer(identifier: "iCloud.com.develiott.Sealwax")
    let zone = CKRecordZone.ID(zoneName: "Mail")
    var database: CKDatabase { container.privateCloudDatabase }

    public init() {}

    public func prepare() async throws {
        guard try await container.accountStatus() == .available else { throw CKError(.notAuthenticated) }
        _ = try await database.save(CKRecordZone(zoneID: zone))
    }

    func recordID(_ kind: Kind, _ id: UUID) -> CKRecord.ID {
        .init(recordName: "\(kind.rawValue)-\(id.uuidString)", zoneID: zone)
    }

    /// Fails if this message already exists, so the first answer wins.
    public func put(_ message: some Encodable, _ kind: Kind, _ id: UUID) async throws {
        let record = CKRecord(recordType: Self.recordType, recordID: recordID(kind, id))
        record["kind"] = kind.rawValue
        record["box"] = try JSONEncoder().encode(message)
        _ = try await database.save(record)
    }

    public func get<T: Decodable>(_ type: T.Type, _ kind: Kind, _ id: UUID) async throws -> T? {
        do {
            // Someone is waiting, and a notification extension gets only seconds.
            let configuration = CKOperation.Configuration()
            configuration.qualityOfService = .userInitiated
            configuration.timeoutIntervalForRequest = 15
            let recordID = recordID(kind, id)
            let record = try await database.configuredWith(configuration: configuration) {
                try await $0.record(for: recordID)
            }
            guard let box = record["box"] as? Data else { throw SealwaxError.protocolError }
            return try JSONDecoder().decode(type, from: box)
        } catch let error as CKError where error.code == .unknownItem {
            return nil
        }
    }

    public func delete(_ kind: Kind, _ id: UUID) async throws {
        do { _ = try await database.deleteRecord(withID: recordID(kind, id)) }
        catch let error as CKError where error.code == .unknownItem {}
    }

    /// Tells the phone that it isn't needed for this request anymore. The marker counts as a request in iCloud, so it
    /// sends a notification, and that runs the extension even when the app was swiped away.
    public func markHandled(_ id: UUID) async throws {
        let record = CKRecord(recordType: Self.recordType, recordID: handledID(id))
        record["kind"] = Kind.request.rawValue
        record["box"] = Data()
        _ = try await database.save(record)
    }

    /// The notification has everything it needs in its own data, so the marker can go right after it was sent.
    public func deleteHandledMark(_ id: UUID) async throws {
        do { _ = try await database.deleteRecord(withID: handledID(id)) }
        catch let error as CKError where error.code == .unknownItem {}
    }

    private func handledID(_ id: UUID) -> CKRecord.ID { .init(recordName: "handled-\(id.uuidString)", zoneID: zone) }

    /// The request that a notification is about, and whether it says that the request was handled.
    public static func subject(of userInfo: [AnyHashable: Any]) -> (request: UUID, handled: Bool)? {
        // Written by the notification extension, for finding a notification again after it was shown.
        if let text = userInfo[shownRequestKey] as? String, let id = UUID(uuidString: text) { return (id, false) }
        guard let notification = CKNotification(fromRemoteNotificationDictionary: userInfo) as? CKQueryNotification,
            let parts = notification.recordID?.recordName.split(separator: "-", maxSplits: 1), parts.count == 2,
            parts[0] == "request" || parts[0] == "handled", let id = UUID(uuidString: String(parts[1]))
        else { return nil }
        return (id, parts[0] == "handled")
    }

    public func requests() async throws -> [(id: UUID, box: Sealed)] {
        var records: [CKRecord] = []
        var token: CKServerChangeToken?
        var more = true
        while more {
            let page = try await database.recordZoneChanges(inZoneWith: zone, since: token)
            records += try page.modificationResultsByID.values.map { try $0.get().record }
            token = page.changeToken
            more = page.moreComing
        }
        let answered = Set(records.filter { $0["kind"] == Kind.answer.rawValue }.map {
            $0.recordID.recordName.dropFirst("answer-".count)
        })
        return records.compactMap { record in
            guard record["kind"] == Kind.request.rawValue, record.recordID.recordName.hasPrefix("request-"),
                let data = record["box"] as? Data else { return nil }
            let name = record.recordID.recordName.dropFirst("request-".count)
            guard !answered.contains(name), let id = UUID(uuidString: String(name)),
                let box = try? JSONDecoder().decode(Sealed.self, from: data)
            else { return nil }
            return (id, box)
        }
    }

    /// What iCloud will send for new requests. For finding out why a notification is missing or plain.
    public func describeSubscriptions() async throws -> [String] {
        try await database.allSubscriptions().map {
            "\($0.subscriptionID): type \($0.subscriptionType.rawValue), mutable content \($0.notificationInfo?.shouldSendMutableContent ?? false)"
        }
    }

    /// The names of all messages in iCloud, to find ones that were left behind.
    public func messageNames() async throws -> [String] {
        try await database.recordZoneChanges(inZoneWith: zone, since: nil).modificationResultsByID.keys
            .map(\.recordName)
    }

    #if DEBUG
    /// Does everything the devices do in iCloud once, with an empty box, and cleans up.
    public func selfCheck(_ log: (String) -> Void) async throws {
        let id = UUID()
        try await put(Sealed(encapsulatedKey: Data(), mlkemCiphertext: nil, ciphertext: Data()), .request, id)
        log("saved a message")
        try await subscribe()
        log("subscribed")
        _ = try await database.deleteSubscription(withID: Self.subscriptionID)
        log("unsubscribed")
        let found = try await requests().contains { $0.id == id }
        log("listed, found=\(found)")
        try await delete(.request, id)
        let gone = try await get(Sealed.self, .request, id) == nil
        guard found, gone else { throw SealwaxError.protocolError }
    }
    #endif

    /// Asks iCloud to notify this device about new requests. The text is fixed: iCloud can't read the request.
    /// A message must have been saved before, or iCloud doesn't know the record type yet.
    public func subscribe() async throws {
        try await subscribeToRequests()
        // Version 0.4 used silent notifications, which never reach an app that was swiped away.
        _ = try? await database.deleteSubscription(withID: "changes-1")
    }

    private func subscribeToRequests() async throws {
        do {
            _ = try await database.subscription(for: Self.subscriptionID)
            return
        } catch let error as CKError where error.code == .unknownItem {}
        let subscription = CKQuerySubscription(
            recordType: Self.recordType, predicate: NSPredicate(format: "kind == %@", Kind.request.rawValue),
            subscriptionID: Self.subscriptionID, options: .firesOnRecordCreation)
        subscription.zoneID = zone
        let info = CKSubscription.NotificationInfo()
        info.title = "Approval needed"
        info.alertBody = "Your Mac wants to use a secret."
        info.soundName = "default"
        // Lets the notification extension replace the fixed text with the decrypted request.
        info.shouldSendMutableContent = true
        subscription.notificationInfo = info
        _ = try await database.save(subscription)
        // The first version's subscription. Removed only now, so that notifications never stop.
        _ = try? await database.deleteSubscription(withID: "requests")
    }
}

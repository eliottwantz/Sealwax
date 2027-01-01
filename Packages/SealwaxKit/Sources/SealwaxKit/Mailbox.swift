import CloudKit
import Foundation

/// Carries sealed messages between the devices through the user's private iCloud database.
public struct Mailbox: Sendable {
    public enum Kind: String, Sendable { case pairing, welcome, grant, cancelled, request, answer }

    public static let shownRequestKey = "sealwax-request"
    static let recordType = "Message"
    /// Changes whenever the subscription does, because a saved one is never updated.
    static let subscriptionID = "requests-2"
    let container = CKContainer(identifier: Identity.container)
    let zone = CKRecordZone.ID(zoneName: "Mail")
    var database: CKDatabase { container.privateCloudDatabase }

    public init() {}

    public func prepare() async throws {
        guard try await container.accountStatus() == .available else { throw CKError(.notAuthenticated) }
        let zone = CKRecordZone(zoneID: zone)
        _ = try await quickly { try await $0.save(zone) }
    }

    /// Someone is waiting. On some networks iCloud's connections go silent, and by default each would be given a whole
    /// minute, so this gives up early and tries again on what is then usually a working connection.
    func quickly<T: Sendable>(
        _ body: @Sendable (CKDatabase) async throws -> T
    ) async throws -> T {
        func attempt(_ timeout: TimeInterval) async throws -> T {
            let configuration = CKOperation.Configuration()
            configuration.qualityOfService = .userInitiated
            configuration.timeoutIntervalForRequest = timeout
            configuration.timeoutIntervalForResource = 12
            return try await database.configuredWith(configuration: configuration, body: body)
        }
        // The first is short, because a connection that was quiet for a while is the likeliest to be dead.
        for timeout in [3.0, 6] {
            do { return try await attempt(timeout) }
            catch let error as CKError where error.code == .networkFailure { try Task.checkCancellation() }
        }
        return try await attempt(6)
    }

    /// Repeats something that must get through while iCloud can't be reached, for about `time`. Other errors end it.
    public static func persist<T>(
        for time: Duration = .seconds(60), pause: Duration = .seconds(1), _ body: () async throws -> T
    ) async throws -> T {
        let end = ContinuousClock.now + time
        while true {
            do { return try await body() } catch let error as CKError where isTemporary(error) {
                guard ContinuousClock.now < end else { throw SealwaxError.unreachable }
                try await Task.sleep(for: max(pause, .seconds(error.retryAfterSeconds ?? 0)))
            }
        }
    }

    private static func isTemporary(_ error: CKError) -> Bool {
        [.networkFailure, .networkUnavailable, .serviceUnavailable, .requestRateLimited, .zoneBusy].contains(error.code)
    }

    func recordID(_ kind: Kind, _ id: UUID) -> CKRecord.ID {
        .init(recordName: "\(kind.rawValue)-\(id.uuidString)", zoneID: zone)
    }

    /// Fails if this message already exists, so the first answer wins.
    public func put(_ message: some Encodable, _ kind: Kind, _ id: UUID) async throws {
        try await save(JSONEncoder().encode(message), kind, recordID(kind, id))
    }

    private func save(_ box: Data, _ kind: Kind, _ id: CKRecord.ID) async throws {
        do {
            try await quickly {
                let record = CKRecord(recordType: Self.recordType, recordID: id)
                record["kind"] = kind.rawValue
                record["box"] = box
                _ = try await $0.save(record)
            }
        } catch let error as CKError where error.code == .serverRecordChanged && error.serverRecord?["box"] == box {
            // An earlier try arrived, and only its reply was lost.
        }
    }

    public func get<T: Decodable>(_ type: T.Type, _ kind: Kind, _ id: UUID) async throws -> T? {
        do {
            let recordID = recordID(kind, id)
            let record = try await quickly { try await $0.record(for: recordID) }
            guard let box = record["box"] as? Data else { throw SealwaxError.protocolError }
            return try JSONDecoder().decode(type, from: box)
        } catch let error as CKError where error.code == .unknownItem {
            return nil
        }
    }

    public func delete(_ kind: Kind, _ id: UUID) async throws {
        let recordID = recordID(kind, id)
        do { _ = try await quickly { try await $0.deleteRecord(withID: recordID) } }
        catch let error as CKError where error.code == .unknownItem {}
    }

    /// Tells the other device that this pairing won't happen. It's only a hint, and holds nothing worth protecting.
    public func cancelPairing(_ id: UUID) async throws { try await put([id], .cancelled, id) }

    public func checkPairingCancelled(_ id: UUID) async throws {
        guard let found = try? await get([UUID].self, .cancelled, id), found == [id] else { return }
        try? await delete(.cancelled, id)
        throw SealwaxError.pairingCancelled
    }

    /// Tells the phone that it isn't needed for this request anymore. The marker counts as a request in iCloud, so it
    /// sends a notification, and that runs the extension even when the app was swiped away.
    public func markHandled(_ id: UUID) async throws {
        try await save(Data(), .request, handledID(id))
    }

    /// The notification has everything it needs in its own data, so the marker can go right after it was sent.
    public func deleteHandledMark(_ id: UUID) async throws {
        let recordID = handledID(id)
        do { _ = try await quickly { try await $0.deleteRecord(withID: recordID) } }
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
            let since = token
            let page = try await quickly { try await $0.recordZoneChanges(inZoneWith: zone, since: since) }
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
        try await quickly { try await $0.allSubscriptions() }.map {
            "\($0.subscriptionID): type \($0.subscriptionType.rawValue), mutable content \($0.notificationInfo?.shouldSendMutableContent ?? false)"
        }
    }

    /// The names of all messages in iCloud, to find ones that were left behind.
    public func messageNames() async throws -> [String] {
        let zone = zone
        return try await quickly { try await $0.recordZoneChanges(inZoneWith: zone, since: nil).modificationResultsByID.keys
            .map(\.recordName) }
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
            _ = try await quickly { try await $0.subscription(for: Self.subscriptionID) }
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

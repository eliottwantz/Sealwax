import CloudKit
import CryptoKit
import Foundation
import Observation

/// The vault's copy in iCloud. iCloud sees only how many records there are, how big they are and when they change.
/// It uses the record type of the messages, in a zone of its own.
actor VaultCloud {
    /// Says which vault this is, and lets the recovery key open it.
    struct Root: Codable, Sendable {
        var vaultID: Data
        var cloudKey: Sealed
    }

    static let root = "vault"
    private let mailbox = Mailbox()
    private let zone = CKRecordZone.ID(zoneName: "Vault")
    private var records: [String: CKRecord] = [:]
    private var token: CKServerChangeToken?
    private var isPrepared = false

    /// Everything in iCloud, by name. Only what changed is downloaded.
    func contents() async throws -> [String: Data] {
        if !isPrepared {
            let zone = CKRecordZone(zoneID: zone)
            _ = try await mailbox.quickly { try await $0.save(zone) }
            isPrepared = true
        }
        var more = true
        while more {
            let (zone, since) = (zone, token)
            do {
                let page = try await mailbox.quickly { try await $0.recordZoneChanges(inZoneWith: zone, since: since) }
                for (id, result) in page.modificationResultsByID { records[id.recordName] = try result.get().record }
                for deletion in page.deletions { records[deletion.recordID.recordName] = nil }
                (token, more) = (page.changeToken, page.moreComing)
            } catch let error as CKError where error.code == .changeTokenExpired && since != nil {
                (token, records) = (nil, [:])
            }
        }
        return records.compactMapValues { $0["box"] as? Data }
    }

    /// Fails if another device changed it since `contents`.
    func save(_ data: Data, _ name: String) async throws {
        let record = records[name] ?? CKRecord(recordType: Mailbox.recordType, recordID: .init(recordName: name, zoneID: zone))
        record["kind"] = "vault"
        record["box"] = data
        do { records[name] = try await mailbox.quickly { try await $0.save(record) } }
        catch {
            // The change is on our copy only. The next look gets iCloud's again.
            (token, records) = (nil, [:])
            throw error
        }
    }
}

/// Runs one piece of work at a time.
@MainActor
final class Turns {
    private var running: Task<Void, any Error>?

    func run(_ body: @escaping @MainActor () async throws -> Void) async throws {
        while let running { _ = try? await running.value }
        let task = Task {
            // Cleared in here, before anyone waiting goes on. Waiting for a finished task never pauses, so otherwise the
            // loop above would keep this thread to itself forever.
            defer { running = nil }
            try await body()
        }
        running = task
        try await task.value
    }
}

/// This device's copy of the vault. Saves every change, and then shares it through iCloud.
@MainActor @Observable
public final class VaultStore {
    public private(set) var vault: Vault?
    /// Why the last look in iCloud failed.
    public private(set) var problem: String?
    private let device: VaultDevice
    @ObservationIgnored private let cloud = VaultCloud()
    @ObservationIgnored private let turns = Turns()
    @ObservationIgnored private let isDemo: Bool

    public init(_ device: VaultDevice) throws {
        self.device = device
        isDemo = false
        vault = try KeychainStore.read(SavedItem.vault).map { try JSONDecoder().decode(Vault.self, from: $0) }
    }

    /// Never saves anything.
    public init(demo vault: Vault?, _ device: VaultDevice) {
        self.device = device
        self.vault = vault
        isDemo = true
    }

    private func save(_ new: Vault) throws {
        guard new != vault else { return }
        if !isDemo { try KeychainStore.write(JSONEncoder().encode(new), SavedItem.vault) }
        vault = new
    }

    /// Makes one change and shares it. Without internet, it's shared later.
    public func change(_ body: (inout Vault) throws -> Void) throws {
        guard var new = vault else { throw SealwaxError.notConnected }
        try body(&new)
        try save(new)
        Task { try? await sync() }
    }

    // MARK: Beginning and end

    public func hasCloudVault() async throws -> Bool { try await Mailbox.persist(for: .seconds(30)) { try await cloud.contents()[VaultCloud.root] != nil } }

    /// Replaces the vault in iCloud, if there is one.
    public func create(recovery: RecoveryKey, key: HybridPublicKey?) async throws {
        var new = Vault(recovery: try recovery.pair.publicKey)
        new.setKey(key, of: device)
        try await claimCloud(&new)
        try save(new)
    }

    /// Takes the vault of the other device. Its secrets come from iCloud.
    public func join(_ invitation: Vault, key: HybridPublicKey?) throws {
        var new = invitation
        if let vault, vault.id == invitation.id { new.merge(vault.records) }
        new.setKey(key, of: device)
        try save(new)
        Task { try? await sync() }
    }

    /// Brings back the vault from iCloud after both devices were lost.
    public func recover(with key: RecoveryKey, deviceKey: HybridPublicKey?) async throws {
        let pair = try key.pair, contents = try await Mailbox.persist(for: .seconds(30)) { try await cloud.contents() }
        guard let root = contents[VaultCloud.root] else { throw SealwaxError.noCloudVault }
        var new: Vault
        do { new = try Vault.recovered(JSONDecoder().decode(VaultCloud.Root.self, from: root).cloudKey, with: pair) }
        catch { throw SealwaxError.badRecoveryKey }
        new.merge(Self.secrets(in: contents, of: new))
        new.setKey(deviceKey, of: device)
        try new.relock(with: pair)
        // The lost devices must not write to it anymore.
        new.changeCloudKey()
        try await claimCloud(&new)
        try save(new)
        try await sync()
    }

    /// Shuts out a lost phone: it can no longer read or write the vault in iCloud, and gets no new secret.
    /// Without internet, the part in iCloud happens later.
    public func removePhone() throws {
        guard var new = vault else { return }
        new.setKey(nil, of: .phone)
        new.changeCloudKey()
        try save(new)
        Task { try? await sync() }
    }

    /// Forgets the vault on this device only.
    public func forget() {
        if !isDemo { KeychainStore.delete(SavedItem.vault) }
        vault = nil
    }

    private func claimCloud(_ vault: inout Vault) async throws {
        guard !isDemo else { return }
        let root = try JSONEncoder().encode(VaultCloud.Root(vaultID: vault.id, cloudKey: vault.sealedCloudKey()))
        try await Mailbox.persist(for: .seconds(30)) {
            _ = try await cloud.contents()
            try await cloud.save(root, VaultCloud.root)
        }
        vault.claimsCloud = false
    }

    // MARK: iCloud

    private static func secrets(in contents: [String: Data], of vault: Vault) -> [VaultSecret] {
        // What doesn't open is from before a device was removed, or isn't ours.
        contents.compactMap { name, data in UUID(uuidString: name).flatMap { try? vault.openFromCloud(data, id: $0) } }
    }

    /// Takes what the other device changed, and sends what it doesn't have yet.
    public func sync() async throws {
        guard !isDemo else { return }
        do {
            // Each one looks again, because a change may have been made after the running one looked.
            // One dropped connection, such as after sleep, isn't worth a warning.
            try await turns.run { try await Mailbox.persist(for: .seconds(10)) { try await self.syncOnce() } }
            problem = nil
        } catch SealwaxError.unreachable {
            problem = "No connection. Changes are shared later."
            throw SealwaxError.unreachable
        } catch {
            problem = error.localizedDescription
            throw error
        }
    }

    private func syncOnce() async throws {
        for attempt in 1... {
            let contents = try await cloud.contents()
            guard var new = vault else { return }
            if new.claimsCloud || contents[VaultCloud.root] == nil {
                try await claimCloud(&new)
            } else if let root = contents[VaultCloud.root] {
                // A device that was removed still has the old one, and must not write over the new one.
                guard try JSONDecoder().decode(VaultCloud.Root.self, from: root).vaultID == new.id else { throw SealwaxError.otherVault }
            }
            let remote = Self.secrets(in: contents, of: new)
            new.merge(remote)
            let other = device.other, otherName = "device-\(other.rawValue)", ownName = "device-\(device.rawValue)"
            if let member = contents[otherName].flatMap({ try? new.openFromCloud(Member.self, $0, as: otherName) }) {
                new.offer(member, of: other)
            }
            try save(new)

            let known = Dictionary(uniqueKeysWithValues: remote.map { ($0.id, $0) })
            var own = new[device]
            own.offered = nil
            do {
                for secret in new.records where known[secret.id] != secret {
                    try await cloud.save(new.sealedForCloud(secret), secret.id.uuidString)
                }
                if contents[ownName].flatMap({ try? new.openFromCloud(Member.self, $0, as: ownName) }) != own {
                    try await cloud.save(new.sealedForCloud(own, as: ownName), ownName)
                }
                // Something may have changed here while sending.
                if vault == new { return }
            } catch let error as CKError where error.code == .serverRecordChanged && attempt < 5 {}
            if attempt >= 5 { return }
        }
    }
}

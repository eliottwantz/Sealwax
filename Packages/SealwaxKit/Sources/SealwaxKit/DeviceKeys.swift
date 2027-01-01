import CryptoKit
import Foundation
import Security

/// Names of the saved items. A number goes up when a format changes, so that old data is never misread.
public enum SavedItem {
    public static let mlkem = "mlkem"
    /// On the iPhone.
    public static let inbox = "inbox", approval = "approval", mac = "mac-3", channel = "channel"
    /// On the Mac.
    public static let macIdentity = "mac-identity", macApproval = "mac-approval", phone = "phone-3"
    public static let vault = "vault"

    /// Deletes what earlier versions saved, and no version uses anymore.
    public static func deleteOld() { for name in ["mac", "phone", "1password", "mac-2", "phone-2", "1password-2"] { KeychainStore.delete(name) } }
}

/// Small items in the data protection keychain, readable only by Sealwax and only on this device.
public enum KeychainStore {
    private static func query(_ name: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword, kSecAttrService: Identity.id, kSecAttrAccount: name,
            kSecUseDataProtectionKeychain: true,
        ]
    }

    public static func read(_ name: String) throws -> Data? {
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query(name).merging([kSecReturnData: true]) { $1 } as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
        return result as? Data
    }

    public static func delete(_ name: String) { SecItemDelete(query(name) as CFDictionary) }

    /// Readable while the device is locked, once it has been unlocked after a restart.
    public static func write(_ data: Data, _ name: String) throws {
        // Changed in place, so that an interrupted save never loses the old one.
        let status = SecItemUpdate(query(name) as CFDictionary, [kSecValueData: data] as CFDictionary)
        guard status != errSecSuccess else { return }
        guard status == errSecItemNotFound else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
        let attributes: [CFString: Any] = [
            kSecValueData: data, kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let added = SecItemAdd(query(name).merging(attributes) { $1 } as CFDictionary, nil)
        guard added == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(added)) }
    }
}

public typealias EnclaveKey = SecureEnclave.P256.KeyAgreement.PrivateKey
public typealias EnclaveMLKEM = SecureEnclave.MLKEM768.PrivateKey
public typealias EnclavePair = HybridKey<EnclaveKey, EnclaveMLKEM>

extension SecureEnclave.MLKEM768.PrivateKey {
    /// This device's ML-KEM key, made on first use. Works while the device is locked, and asks for nothing.
    public static func saved() throws -> EnclaveMLKEM {
        if let saved = try KeychainStore.read(SavedItem.mlkem) { return try EnclaveMLKEM(dataRepresentation: saved) }
        let key = try EnclaveMLKEM(accessControl: EnclaveKey.backgroundAccess())
        try KeychainStore.write(key.dataRepresentation, SavedItem.mlkem)
        return key
    }
}

extension SecureEnclave.P256.KeyAgreement.PrivateKey {
    /// A key that works while the device is locked, and asks for nothing.
    public static func background() throws -> EnclaveKey {
        try EnclaveKey(accessControl: backgroundAccess())
    }

    static func backgroundAccess() throws -> SecAccessControl {
        try access(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage)
    }

    /// The access rule of the approval key: Face ID or Touch ID, no passcode, and gone if the enrolled faces change.
    public static func biometricAccess() throws -> SecAccessControl {
        try access(kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet])
    }

    public static func biometric() throws -> EnclaveKey {
        try EnclaveKey(accessControl: biometricAccess())
    }

    /// Loads the named background key, or makes it.
    public static func background(named name: String) throws -> EnclaveKey {
        if let saved = try KeychainStore.read(name) { return try EnclaveKey(dataRepresentation: saved) }
        let key = try background()
        try KeychainStore.write(key.dataRepresentation, name)
        return key
    }

    private static func access(_ accessible: CFString, _ flags: SecAccessControlCreateFlags) throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, accessible, flags, &error) else {
            throw error!.takeRetainedValue()
        }
        return access
    }
}

import CryptoKit
import Foundation
import Security

/// Small items in the data protection keychain, readable only by Sealwax and only on this device.
public enum KeychainStore {
    private static func query(_ name: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword, kSecAttrService: "com.develiott.Sealwax", kSecAttrAccount: name,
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
        SecItemDelete(query(name) as CFDictionary)
        let attributes: [CFString: Any] = [
            kSecValueData: data, kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let status = SecItemAdd(query(name).merging(attributes) { $1 } as CFDictionary, nil)
        guard status == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
    }
}

public typealias EnclaveKey = SecureEnclave.P256.KeyAgreement.PrivateKey

extension SecureEnclave.P256.KeyAgreement.PrivateKey {
    /// A key that works while the device is locked, and asks for nothing.
    public static func background() throws -> EnclaveKey {
        try make(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage)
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

    private static func make(_ accessible: CFString, _ flags: SecAccessControlCreateFlags) throws -> EnclaveKey {
        try EnclaveKey(accessControl: access(accessible, flags))
    }

    private static func access(_ accessible: CFString, _ flags: SecAccessControlCreateFlags) throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, accessible, flags, &error) else {
            throw error!.takeRetainedValue()
        }
        return access
    }
}

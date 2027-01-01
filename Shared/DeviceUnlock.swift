import CryptoKit
import LocalAuthentication
import SealwaxKit

/// This device's approval key. Each Face ID or Touch ID check covers one action only.
enum DeviceUnlock {
    /// A new key. What the old one could open must be unlocked again by the other device.
    static func makeKey(_ name: String) throws -> HybridPublicKey {
        let key = try EnclaveKey.biometric()
        try KeychainStore.write(key.dataRepresentation, name)
        return try EnclavePair(p256: key, mlkem: .saved()).publicKey
    }

    static func unlock<T>(_ name: String, reason: String, _ body: (EnclavePair) async throws -> T) async throws -> T {
        guard let saved = try KeychainStore.read(name) else { throw SealwaxError.noTouchID }
        let context = LAContext()
        defer { context.invalidate() }
        try await context.evaluateAccessControl(EnclaveKey.biometricAccess(), operation: .useKeyKeyExchange, localizedReason: reason)
        return try await body(EnclavePair(p256: EnclaveKey(dataRepresentation: saved, authenticationContext: context), mlkem: .saved()))
    }

    static func isCancel(_ error: any Error) -> Bool {
        guard let error = error as? LAError else { return false }
        return [.userCancel, .systemCancel, .appCancel].contains(error.code)
    }
}

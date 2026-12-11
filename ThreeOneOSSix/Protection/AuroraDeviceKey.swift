// language: Swift, file: AuroraDeviceKey.swift, target: iOS 16+, arm64
// Secure Enclave P-256 key, ThisDeviceOnly. The private key never leaves the
// device; only the public key goes to the server during activation. When the
// Enclave is unavailable (simulator, older hardware) the same API falls back to
// a software key in the Keychain so licence binding still works.
import Foundation
import Security

enum AuroraDeviceKeyError: Error {
    case unavailable
    case signingFailed
}

struct AuroraDeviceKey {
    static let tag = Data(AuroraObfuscatedConstants.deviceKeyService.utf8)
    static var service: String { AuroraObfuscatedConstants.deviceKeyService }

    private static func baseQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        ]
    }

    private static func loadPrivate() -> SecKey? {
        var query = baseQuery()
        query[kSecReturnRef as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
        return (item as! SecKey)
    }

    private static func publicKey(from item: CFTypeRef?) -> SecKey? {
        guard let item else { return nil }
        return SecKeyCopyPublicKey(item as! SecKey)
    }

    /// Creates the key once. Returns the public key for server registration.
    static func ensure() throws -> Data {
        if let key = loadPrivate(), let publicKey = SecKeyCopyPublicKey(key),
           let raw = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? {
            return raw
        }

        var attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            ],
        ]
        #if !targetEnvironment(simulator)
        attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        #endif

        var error: Unmanaged<CFError>?
        if let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) {
            guard let publicKey = SecKeyCopyPublicKey(key),
                  let raw = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
                throw AuroraDeviceKeyError.unavailable
            }
            return raw
        }

        // Secure Enclave refused (entitlement stripped by a signer, hardware
        // without an enclave, or a locked device during first run). Retry in
        // software.
        attributes.removeValue(forKey: kSecAttrTokenID as String)
        if let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
           let publicKey = SecKeyCopyPublicKey(key),
           let raw = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? {
            return raw
        }
        throw AuroraDeviceKeyError.unavailable
    }

    static var publicKeyBase64: String? {
        guard let key = loadPrivate(), let publicKey = SecKeyCopyPublicKey(key),
              let raw = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else { return nil }
        return raw.base64EncodedString()
    }

    static func sign(challenge: Data) throws -> Data {
        guard let key = loadPrivate() else { throw AuroraDeviceKeyError.unavailable }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256,
                                                    challenge as CFData, &error) as Data? else {
            throw AuroraDeviceKeyError.signingFailed
        }
        return signature
    }

    static var isEnclaveBacked: Bool {
        guard let key = loadPrivate(),
              let attributes = SecKeyCopyAttributes(key) as? [String: Any] else { return false }
        return attributes[kSecAttrTokenID as String] as? String
            == kSecAttrTokenIDSecureEnclave as String
    }

    static func reset() {
        SecItemDelete(baseQuery() as CFDictionary)
    }
}

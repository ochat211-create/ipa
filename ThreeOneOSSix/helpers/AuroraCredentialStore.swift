import Foundation
import Security

protocol AuroraCredentialStoring {
    func load() throws -> String?
    func save(_ key: String) throws
    func remove() throws
}

/// The host sign-in key is device-local. VPN access uses a separate shared Keychain service.
struct AuroraKeychainCredentialStore: AuroraCredentialStoring {
    private let enabledKey = "aurora.saved-key.enabled"
    private var query: [String: Any] { [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "com.aurora.ios.license",
        kSecAttrAccount as String: "saved-license-key"
    ] }

    func load() throws -> String? {
        guard UserDefaults.standard.bool(forKey: enabledKey) else { return nil }
        var request = query
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data,
              let key = String(data: data, encoding: .utf8) else {
            throw AuroraClientError("KEY_STORAGE_UNAVAILABLE")
        }
        return key
    }

    func save(_ key: String) throws {
        let attributes: [String: Any] = [
            kSecValueData as String: Data(key.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        var status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(query.merging(attributes) { _, value in value } as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw AuroraClientError("KEY_STORAGE_UNAVAILABLE") }
        UserDefaults.standard.set(true, forKey: enabledKey)
    }

    func remove() throws {
        // Disable restore first, even if a locked/unavailable keychain rejects deletion.
        UserDefaults.standard.set(false, forKey: enabledKey)
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw AuroraClientError("KEY_STORAGE_UNAVAILABLE")
        }
    }
}

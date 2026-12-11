import Foundation
import Security

struct AuroraVPNAccessGrant: Codable, Equatable, Sendable {
    let id: String
    let token: String
    let hwid: String
    let expiresAt: Date
    let sessionExpiresAt: Date
    let profileDigest: String

    var session: AuroraLicenseSession {
        AuroraLicenseSession(token: token, plan: "", expiresAt: expiresAt, sessionExpiresAt: sessionExpiresAt)
    }
}

protocol AuroraVPNAccessStoring: Sendable {
    func load(id: String) throws -> AuroraVPNAccessGrant?
    func save(_ grant: AuroraVPNAccessGrant) throws
    func remove(id: String) throws
    func removeAll() throws
}

struct AuroraVPNAccessKeychain: AuroraVPNAccessStoring {
    static let errorDomain = "AURORA.VPN.Keychain"
    static let groupSuffix = "com.aurora.ios.vpn-access"
    private final class GroupCache: @unchecked Sendable {
        let lock = NSLock()
        var value: String?
    }
    private static let cache = GroupCache()
    private static func accessGroup() throws -> String {
        cache.lock.lock()
        defer { cache.lock.unlock() }
        if let value = cache.value { return value }
        // Ask Keychain for this signed process's actual default group. This
        // avoids guessing an Apple Team/AppIdentifier prefix after signing.
        let account = UUID().uuidString
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: "com.aurora.ios.group-probe",
                                    kSecAttrAccount as String: account]
        var add = query
        add[kSecValueData as String] = Data([0])
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        add[kSecReturnAttributes as String] = true
        var result: CFTypeRef?
        let status = SecItemAdd(add as CFDictionary, &result)
        guard status == errSecSuccess else { throw failure(status) }
        defer { SecItemDelete(query as CFDictionary) }
        guard let attributes = result as? [String: Any],
              let group = attributes[kSecAttrAccessGroup as String] as? String,
              let separator = group.firstIndex(of: "."), separator != group.startIndex else {
            throw failure(errSecMissingEntitlement)
        }
        let value = String(group[..<separator]) + "." + groupSuffix
        cache.value = value
        return value
    }

    private func query(id: String? = nil) throws -> [String: Any] {
        var value: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                   kSecAttrService as String: "com.aurora.ios.vpn-license",
                                   kSecAttrAccessGroup as String: try Self.accessGroup()]
        if let id { value[kSecAttrAccount as String] = id }
        return value
    }
    func load(id: String) throws -> AuroraVPNAccessGrant? {
        guard UUID(uuidString: id) != nil else { throw AuroraClientError("VPN_ACCESS_MISSING") }
        var request = try query(id: id)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw Self.failure(status) }
        guard let data = item as? Data, data.count <= 16384 else { throw AuroraClientError("VPN_ACCESS_MISSING") }
        return try JSONDecoder().decode(AuroraVPNAccessGrant.self, from: data)
    }
    func save(_ grant: AuroraVPNAccessGrant) throws {
        let request = try query(id: grant.id)
        let attributes: [String: Any] = [kSecValueData as String: try JSONEncoder().encode(grant),
                                        kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        var status = SecItemUpdate(request as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound { status = SecItemAdd(request.merging(attributes) { _, value in value } as CFDictionary, nil) }
        guard status == errSecSuccess else { throw Self.failure(status) }
    }
    func remove(id: String) throws { try remove(try query(id: id)) }
    func removeAll() throws { try remove(try query()) }
    private func remove(_ request: [String: Any]) throws {
        let status = SecItemDelete(request as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw Self.failure(status) }
    }
    private static func failure(_ status: OSStatus) -> NSError {
        NSError(domain: errorDomain, code: Int(status), userInfo: [
            NSLocalizedDescriptionKey: "VPN authorization is unavailable. The app and extension require the same signed Keychain Sharing group."
        ])
    }
}

struct AuroraVPNAuthorization: Sendable {
    let grant: AuroraVPNAccessGrant
    let session: AuroraLicenseSession
}

struct AuroraVPNLicenseAuthorizer {
    let client: AuroraLicenseClient
    let store: any AuroraVPNAccessStoring
    init(client: AuroraLicenseClient = AuroraLicenseClient(), store: any AuroraVPNAccessStoring = AuroraVPNAccessKeychain()) {
        self.client = client; self.store = store
    }
    func authorize(id: String, profileDigest: String, fallback: AuroraVPNAccessGrant? = nil) async throws -> AuroraVPNAuthorization {
        guard UUID(uuidString: id) != nil,
              let grant = (try? store.load(id: id)) ?? fallback,
              grant.id == id, grant.profileDigest == profileDigest,
              !grant.token.isEmpty, !grant.hwid.isEmpty else { throw AuroraClientError("VPN_ACCESS_MISSING") }
        // Settings starts provide no host start options. A cached local flag or
        // cached expiry is never sufficient: every start needs a server decision.
        let session = try await client.heartbeat(session: grant.session, hwid: grant.hwid)
        let result = AuroraVPNAuthorization(grant: grant, session: session)
        try requireStored(result)
        return result
    }
    func refresh(_ value: AuroraVPNAuthorization, now: Date = Date()) async throws -> AuroraVPNAuthorization {
        try requireStored(value)
        guard value.session.expiresAt > now else { throw AuroraClientError("KEY_EXPIRED") }
        let renewed = try await client.heartbeat(session: value.session, hwid: value.grant.hwid)
        try requireStored(value)
        return AuroraVPNAuthorization(grant: value.grant, session: renewed)
    }
    func requireStored(_ value: AuroraVPNAuthorization) throws {
        // With a shared Keychain group the stored copy must still match.
        // Missing entitlement (-34018) means the shared Keychain is absent
        // entirely; the grant from the provider configuration is then
        // authoritative for this start.
        let stored: AuroraVPNAccessGrant?
        do {
            stored = try store.load(id: value.grant.id)
        } catch let error as NSError where error.domain == AuroraVPNAccessKeychain.errorDomain
            && error.code == Int(errSecMissingEntitlement) {
            return
        }
        guard stored == value.grant else { throw AuroraClientError("VPN_ACCESS_MISSING") }
    }
}

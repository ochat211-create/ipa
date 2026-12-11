import Foundation
import Security

private func expect(_ condition: @autoclosure () -> Bool, _ message: String = "", line: UInt = #line) {
    guard condition() else {
        fputs("FAIL session fixture line \(line): \(message)\n", stderr)
        exit(1)
    }
}

private final class MemoryCredentials: AuroraCredentialStoring {
    var key: String?
    func load() throws -> String? { key }
    func save(_ value: String) throws { key = value }
    func remove() throws { key = nil }
}

private final class MemoryVPNAccess: AuroraVPNAccessStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: AuroraVPNAccessGrant] = [:]
    func load(id: String) throws -> AuroraVPNAccessGrant? { lock.lock(); defer { lock.unlock() }; return values[id] }
    func save(_ value: AuroraVPNAccessGrant) throws { lock.lock(); values[value.id] = value; lock.unlock() }
    func remove(id: String) throws { lock.lock(); values[id] = nil; lock.unlock() }
    func removeAll() throws { lock.lock(); values.removeAll(); lock.unlock() }
}

/// Models a re-signed build without the shared Keychain group (-34018).
private final class NoEntitlementVPNAccess: AuroraVPNAccessStoring, @unchecked Sendable {
    private func missing() -> NSError {
        NSError(domain: AuroraVPNAccessKeychain.errorDomain, code: Int(errSecMissingEntitlement))
    }
    func load(id: String) throws -> AuroraVPNAccessGrant? { throw missing() }
    func save(_ value: AuroraVPNAccessGrant) throws { throw missing() }
    func remove(id: String) throws { throw missing() }
    func removeAll() throws { throw missing() }
}

private final class SessionFixture: URLProtocol {
    static var response: (Int, Data) = (200, Data())
    static var count = 0
    static var lastPath: String?
    static var onRequest: (() -> Void)?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        if request.url?.lastPathComponent != "challenge" { Self.count += 1 }
        Self.lastPath = request.url?.path
        if request.url?.lastPathComponent != "challenge" { Self.onRequest?() }
        let (code, raw) = request.url?.lastPathComponent == "challenge" ? (200, LicenseProofFixture.challenge()) : Self.response
        let data = LicenseProofFixture.signed(raw, request: request, body: LicenseProofFixture.body(request))
        let reply = HTTPURLResponse(url: request.url!, statusCode: code, httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: reply, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

@main
private struct SessionTests {
    static func active(lifetime: TimeInterval = 3600, sessionLifetime: TimeInterval = 1800) -> Data {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let now = Date()
        return try! JSONSerialization.data(withJSONObject: ["success": true, "code": "LICENSE_VALID", "data": [
            "ipa_release_id": AuroraIPARelease.id, "ipa_version": AuroraIPARelease.version,
            "status": "active", "plan": "fixture", "remaining_seconds": Int(ceil(lifetime)),
            "expires_at": formatter.string(from: now.addingTimeInterval(lifetime)),
            "session_expires_at": formatter.string(from: now.addingTimeInterval(sessionLifetime)),
            "session_token": "synthetic-session-token"
        ]])
    }
    static func denied(_ code: String) -> Data {
        try! JSONSerialization.data(withJSONObject: ["success": false, "code": code])
    }
    @MainActor
    static func main() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [SessionFixture.self]
        let transport = URLSession(configuration: config)
        defer { transport.invalidateAndCancel() }
        let client = AuroraLicenseClient(baseURL: URL(string: "https://session-fixture.invalid/api/v1/ipa/license")!, transport: transport, receiptVerifier: LicenseProofFixture.verifier)
        let key = "ABCDEFGHIJKLMNOPQ"
        func make(_ credentials: MemoryCredentials, access: MemoryVPNAccess = MemoryVPNAccess()) -> AuroraSessionStore {
            AuroraSessionStore(client: client, credentials: credentials, vpnAccess: access, identityProvider: { "synthetic-installation" })
        }
        for code in ["KEY_EXPIRED", "KEY_BANNED", "KEY_DELETED", "KEY_PAUSED", "INVALID_KEY", "HWID_MISMATCH"] {
            let credentials = MemoryCredentials()
            credentials.key = key
            let access = MemoryVPNAccess()
            let store = make(credentials, access: access)
            var revocations = 0
            store.onAccessRevoked = { revocations += 1 }
            SessionFixture.response = (200, active())
            await store.restoreSavedKey()
            expect(store.isAuthenticated && credentials.key == key, "Saved key must be verified before restore")
            let sharedGrant = try store.vpnGrant(profileDigest: "synthetic-profile")
            try access.save(sharedGrant)
            SessionFixture.response = (403, denied(code))
            do { try await store.authorize(); fatalError("Revoked key authorized") } catch { }
            expect(!store.isAuthenticated && credentials.key == nil && store.errorCode == code)
            let remaining = try access.load(id: sharedGrant.id)
            expect(remaining == nil && revocations == 1, "Revocation must remove Settings-start credentials and request profile cleanup")
        }
        let transient = MemoryCredentials()
        let store = make(transient)
        SessionFixture.response = (200, active())
        await store.login(key.lowercased())
        expect(transient.key == key && store.isAuthenticated)
        SessionFixture.response = (503, denied("MAINTENANCE"))
        do { try await store.authorize(); fatalError("Maintenance authorized") } catch { }
        expect(!store.isAuthenticated && transient.key == key, "Transient failure must retain the saved key")
        SessionFixture.response = (200, active())
        await store.refreshOnForeground()
        expect(store.isAuthenticated)
        let before = SessionFixture.count
        async let first: Void = store.authorize()
        async let second: Void = store.authorize()
        _ = try await (first, second)
        expect(SessionFixture.count == before + 1, "Concurrent validation must share one heartbeat")
        SessionFixture.response = (200, try JSONSerialization.data(withJSONObject: ["success": true,"code": "LOGGED_OUT"]))
        await store.logout()
        expect(!store.isAuthenticated && transient.key == nil)

        let watched = MemoryCredentials()
        let monitored = make(watched)
        SessionFixture.response = (200, active(sessionLifetime: 16))
        await monitored.login(key)
        SessionFixture.response = (403, denied("KEY_BANNED"))
        try await Task.sleep(nanoseconds: 1_500_000_000)
        expect(!monitored.isAuthenticated && watched.key == nil, "Heartbeat must automatically sign out a banned key")

        let expired = MemoryCredentials()
        let timed = make(expired)
        SessionFixture.response = (200, active(lifetime: 0.7, sessionLifetime: 0.6))
        await timed.login(key)
        try await Task.sleep(nanoseconds: 1_700_000_000)
        expect(!timed.isAuthenticated && expired.key == nil && timed.errorCode == "KEY_EXPIRED")
        try await vpnGateTests(client)
        try await remoteStoreTests(client: client, transport: transport)
        let point = Date(timeIntervalSince1970: 1000)
        expect(AuroraLicensePolicy.countdown(expiresAt: point.addingTimeInterval(90061), now: point, daySuffix: "d") == "1d 01:01:01")
        expect(AuroraLicensePolicy.countdown(expiresAt: point.addingTimeInterval(-1), now: point, daySuffix: "d") == "00:00:00")
        print("PASS: verified saved-key restore, all revocations, transient recovery, shared validation, automatic ban/expiry sign-out, Settings credential removal and countdown")
    }
    @MainActor
    static func remoteStoreTests(client: AuroraLicenseClient, transport: URLSession) async throws {
        let credentials = MemoryCredentials()
        let access = MemoryVPNAccess()
        let session = AuroraSessionStore(client: client, credentials: credentials, vpnAccess: access, identityProvider: { "synthetic-installation" })
        let policy = AuroraRemotePolicyStore(client: AuroraRemotePolicyClient(endpoint: URL(string: "https://session-fixture.invalid/api/v1/ipa/status")!, transport: transport))
        policy.onBlocked = { session.suspendAccess($0) }
        expect(!policy.isAllowed, "No authorization before the first remote check")
        SessionFixture.response = (200, active())
        await session.login("ABCDEFGHIJKLMNOPQ")
        let grant = try session.vpnGrant(profileDigest: "fixture")
        try access.save(grant)
        func status(enabled: Bool, maintenance: Bool = false) throws -> Data {
            try JSONSerialization.data(withJSONObject: ["success": true, "data": [
                "release": ["id": AuroraIPARelease.id, "version": AuroraIPARelease.version, "enabled": enabled],
                "access": ["allowed": enabled && !maintenance, "code": !enabled ? "UPDATE_REQUIRED" : maintenance ? "MAINTENANCE" : "OPERATIONAL", "message": "fixture"],
                "maintenance": ["enabled": maintenance, "message": "Synthetic maintenance"], "announcements": []
            ]])
        }
        SessionFixture.response = (200, try status(enabled: false))
        await policy.refresh()
        expect(!policy.isAllowed && policy.blockCode == "UPDATE_REQUIRED" && !session.isAuthenticated)
        let shared = try access.load(id: grant.id)
        expect(shared == nil && credentials.key != nil, "Disabled release removes VPN grant but retains key for the update")
        SessionFixture.response = (200, try status(enabled: true, maintenance: true))
        await policy.refresh()
        expect(!policy.isAllowed && policy.blockCode == "MAINTENANCE")
        SessionFixture.response = (200, try status(enabled: true))
        await policy.refresh()
        expect(policy.isAllowed, "Re-enabled release becomes available")
        SessionFixture.response = (200, active())
        await session.refreshOnForeground()
        expect(session.isAuthenticated, "Saved key still requires real validation after recovery")
        SessionFixture.response = (503, Data())
        await policy.refresh()
        expect(!policy.isAllowed && !session.isAuthenticated && credentials.key != nil, "Unavailable policy fails closed")
        print("PASS: Remote policy gates startup, update, maintenance and network failure, revokes VPN grants and preserves recovery keys")
    }

    @MainActor
    static func vpnGateTests(_ client: AuroraLicenseClient) async throws {
        let access = MemoryVPNAccess()
        let authorizer = AuroraVPNLicenseAuthorizer(client: client, store: access)
        let id = UUID().uuidString
        func rejected(_ code: String, operation: () async throws -> Void) async {
            do { try await operation(); fatalError("Unauthorized Settings start accepted") }
            catch let error as AuroraClientError { expect(error.code == code, "Settings start rejection: " + code) }
            catch { fatalError("Unexpected gate error") }
        }
        let before = SessionFixture.count
        await rejected("VPN_ACCESS_MISSING") { _ = try await authorizer.authorize(id: id, profileDigest: "profile") }
        expect(SessionFixture.count == before, "Install-only state must fail before network/engine startup")
        let grant = AuroraVPNAccessGrant(id: id, token: "synthetic-vpn-token", hwid: "synthetic-installation",
                                         expiresAt: Date().addingTimeInterval(3600), sessionExpiresAt: Date().addingTimeInterval(1800), profileDigest: "profile")
        try access.save(grant)
        await rejected("VPN_ACCESS_MISSING") { _ = try await authorizer.authorize(id: id, profileDigest: "different-profile") }
        SessionFixture.response = (200, active())
        let allowed = try await authorizer.authorize(id: id, profileDigest: "profile")
        expect(SessionFixture.lastPath?.hasSuffix("/heartbeat") == true, "Settings must obtain a real heartbeat decision")
        for code in ["KEY_BANNED", "KEY_DELETED", "KEY_EXPIRED", "SESSION_EXPIRED", "INVALID_SESSION", "HWID_MISMATCH", "UPDATE_REQUIRED", "MAINTENANCE"] {
            SessionFixture.response = (403, denied(code))
            await rejected(code) { _ = try await authorizer.authorize(id: id, profileDigest: "profile") }
            await rejected(code) { _ = try await authorizer.refresh(allowed) }
        }
        SessionFixture.response = (200, active())
        SessionFixture.onRequest = { try? access.remove(id: id) }
        await rejected("VPN_ACCESS_MISSING") { _ = try await authorizer.authorize(id: id, profileDigest: "profile") }
        SessionFixture.onRequest = nil
        try access.save(grant)
        await rejected("KEY_EXPIRED") { _ = try await authorizer.refresh(allowed, now: Date().addingTimeInterval(7200)) }
        try access.removeAll()
        await rejected("VPN_ACCESS_MISSING") { _ = try await authorizer.refresh(allowed) }

        // Re-signed build without Keychain Sharing: the grant travels in the
        // provider configuration and the -34018 store must not veto it.
        let fallbackAuthorizer = AuroraVPNLicenseAuthorizer(client: client, store: NoEntitlementVPNAccess())
        SessionFixture.response = (200, active())
        let viaFallback = try await fallbackAuthorizer.authorize(id: id, profileDigest: "profile", fallback: grant)
        expect(viaFallback.grant == grant, "provider-configuration fallback accepted")
        await rejected("VPN_ACCESS_MISSING") { _ = try await fallbackAuthorizer.authorize(id: id, profileDigest: "profile") }
        expect(SessionFixture.lastPath?.hasSuffix("/heartbeat") == true, "fallback still requires a server decision")
        print("PASS: Settings-start gate rejects absent/mismatched/revoked credentials, all server denials, expiry and sign-out during authorization")
    }

}

import SwiftUI
import Security

/// App-scoped random installation identity; it is not hardware attestation.
enum AuroraInstallationIdentity {
    static func load() throws -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.aurora.ios.installation",
            kSecAttrAccount as String: "installation-id"
        ]
        var lookup = query
        lookup[kSecReturnData as String] = true
        lookup[kSecMatchLimit as String] = kSecMatchLimitOne
        var value: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary, &value)
        if status == errSecSuccess, let data = value as? Data,
           let identity = String(data: data, encoding: .utf8), UUID(uuidString: identity) != nil {
            return identity
        }
        guard status == errSecItemNotFound else { throw AuroraClientError("IDENTITY_UNAVAILABLE") }
        let identity = UUID().uuidString
        var insertion = query
        insertion[kSecValueData as String] = Data(identity.utf8)
        insertion[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard SecItemAdd(insertion as CFDictionary, nil) == errSecSuccess else {
            throw AuroraClientError("IDENTITY_UNAVAILABLE")
        }
        return identity
    }
}

@MainActor
final class AuroraSessionStore: ObservableObject {
    @Published private(set) var session: AuroraLicenseSession?
    @Published private(set) var isBusy = false
    @Published var errorCode: String?
    private let client: AuroraLicenseClient
    private let credentials: AuroraCredentialStoring
    private let vpnAccess: any AuroraVPNAccessStoring
    var onAccessRevoked: (() -> Void)?
    private let identityProvider: () throws -> String
    private let clock: () -> Date
    private var key: String?
    private var identity: String?
    private var generation = 0
    private var monitor: Task<Void, Never>?
    private var validation: Task<AuroraLicenseSession, Error>?
    private var attemptedRestore = false

    init(client: AuroraLicenseClient = AuroraLicenseClient(),
         credentials: AuroraCredentialStoring = AuroraKeychainCredentialStore(),
         vpnAccess: any AuroraVPNAccessStoring = AuroraVPNAccessKeychain(),
         identityProvider: @escaping () throws -> String = AuroraInstallationIdentity.load,
         clock: @escaping () -> Date = Date.init) {
        self.client = client
        self.credentials = credentials
        self.vpnAccess = vpnAccess
        self.identityProvider = identityProvider
        self.clock = clock
    }

    var isAuthenticated: Bool { session != nil }
    deinit { monitor?.cancel(); validation?.cancel() }

    func restoreSavedKey() async {
        guard !attemptedRestore, !isBusy, session == nil else { return }
        attemptedRestore = true
        do {
            guard let saved = try credentials.load() else { return }
            await login(saved)
        } catch { errorCode = "KEY_STORAGE_UNAVAILABLE" }
    }

    func login(_ input: String) async {
        guard !isBusy else { return }
        generation += 1
        let current = generation
        isBusy = true
        errorCode = nil
        defer { if generation == current { isBusy = false } }
        do {
            let normalized = try AuroraLicensePolicy.normalizedKey(input)
            let hwid = try identityProvider()
            let accepted = try await client.authenticate(key: normalized, hwid: hwid)
            guard generation == current else { return }
            do { try credentials.save(normalized) }
            catch {
                try? await client.logout(token: accepted.token)
                throw AuroraClientError("KEY_STORAGE_UNAVAILABLE")
            }
            guard generation == current else { return }
            key = normalized
            identity = hwid
            // The server has just confirmed this key for this device. Seal that
            // answer inside the guard before the session is published, so no
            // view renders the app on a session the guard has not seen yet.
            #if AURORA_GUARD
            AuroraAccess.stamp(accepted, hwid: hwid)
            #endif
            session = accepted
            startMonitoring()
        } catch {
            guard generation == current else { return }
            let code = (error as? AuroraClientError)?.code ?? "NETWORK_ERROR"
            if AuroraLicensePolicy.forgetSavedKey(for: code) {
                try? credentials.remove()
                try? vpnAccess.removeAll()
                onAccessRevoked?()
            }
            errorCode = code
        }
    }

    /// A live server decision is required for protected operations and foreground checks.
    func authorize() async throws {
        guard let existing = session, let key, let identity else { throw AuroraClientError("INVALID_SESSION") }
        guard existing.expiresAt > clock() else {
            invalidate("KEY_EXPIRED")
            throw AuroraClientError("KEY_EXPIRED")
        }
        let current = generation
        let task: Task<AuroraLicenseSession, Error>
        if let pending = validation { task = pending }
        else {
            let client = client
            task = Task {
                do { return try await client.heartbeat(session: existing, hwid: identity) }
                catch let error as AuroraClientError where ["SESSION_EXPIRED", "INVALID_SESSION"].contains(error.code) {
                    return try await client.authenticate(key: key, hwid: identity, validateOnly: true)
                }
            }
            validation = task
        }
        do {
            let renewed = try await task.value
            guard current == generation else { throw CancellationError() }
            validation = nil
            guard renewed.expiresAt > clock() else { throw AuroraClientError("KEY_EXPIRED") }
            // Heartbeat is the only thing that keeps the seal fresh; without it
            // the paid window closes on its own. Sealed before publishing so the
            // paid calls that follow a refresh never race the old epoch.
            #if AURORA_GUARD
            AuroraAccess.stamp(renewed, hwid: identity)
            #endif
            session = renewed
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            if current == generation { invalidate((error as? AuroraClientError)?.code ?? "NETWORK_ERROR") }
            throw error
        }
    }

    func refreshOnForeground() async {
        guard !isBusy else { return }
        if session != nil { try? await authorize() }
        else { attemptedRestore = false; await restoreSavedKey() }
    }

    func logout() async {
        let token = session?.token
        var storageFailed = false
        do { try credentials.remove() } catch { storageFailed = true }
        clear()
        if storageFailed { errorCode = "KEY_STORAGE_UNAVAILABLE" }
        guard let token else { return }
        do { try await client.logout(token: token) }
        catch { if !storageFailed { errorCode = "LOGOUT_LOCAL_ONLY" } }
    }

    func vpnGrant(profileDigest: String) throws -> AuroraVPNAccessGrant {
        guard let session, let identity, session.expiresAt > clock() else { throw AuroraClientError("INVALID_SESSION") }
        return AuroraVPNAccessGrant(id: UUID().uuidString, token: session.token, hwid: identity,
                                    expiresAt: session.expiresAt, sessionExpiresAt: session.sessionExpiresAt,
                                    profileDigest: profileDigest)
    }

    func suspendAccess(_ code: String) { invalidate(code) }

    private func invalidate(_ code: String) {
        if AuroraLicensePolicy.forgetSavedKey(for: code) { try? credentials.remove() }
        clear()
        errorCode = code
    }

    private func clear() {
        // Remove Settings-start credentials before publishing sign-out.
        try? vpnAccess.removeAll()
        // The seal dies with the session: a signed-out process cannot run paid
        // operations even if it kept a token in a static.
        #if AURORA_GUARD
        AuroraAccess.clear()
        #endif
        generation += 1
        monitor?.cancel()
        monitor = nil
        validation?.cancel()
        validation = nil
        session = nil
        key = nil
        identity = nil
        isBusy = false
        onAccessRevoked?()
    }

    private func startMonitoring() {
        monitor?.cancel()
        monitor = Task { [weak self] in
            while !Task.isCancelled {
                guard let current = self?.session, let now = self?.clock() else { return }
                let interval = AuroraLicensePolicy.nextCheckInterval(session: current, now: now)
                if interval > 0 {
                    do { try await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000)) }
                    catch { return }
                }
                guard !Task.isCancelled, let self else { return }
                do { try await self.authorize() }
                catch { return }
            }
        }
    }
}

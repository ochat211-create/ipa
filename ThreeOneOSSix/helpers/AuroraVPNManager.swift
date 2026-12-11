import Foundation
import Combine
import NetworkExtension

@MainActor
final class AuroraVPNManager: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published private(set) var isBusy = false
    @Published var errorMessage: String?
    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?
    private var generation = 0
    private var wantsConnection = false
    private let access: any AuroraVPNAccessStoring = AuroraVPNAccessKeychain()
    private var connecting: Task<Void, Never>?
    private var revoking: Task<Void, Never>?

    init() {
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] notification in
            Task { @MainActor in
                guard let self, let connection = notification.object as? NEVPNConnection,
                      connection === self.manager?.connection else { return }
                self.status = connection.status
                if self.wantsConnection, [.disconnected, .invalid].contains(connection.status) { self.readDisconnectError(connection) }
            }
        }
        Task { await reload() }
    }
    deinit {
        connecting?.cancel(); revoking?.cancel()
        if let observer { NotificationCenter.default.removeObserver(observer) }
    }
    var isConnected: Bool { status == .connected || status == .reasserting }
    /// Only this app's established tunnel permits Inject. Reasserting and
    /// pending preference/connection changes remain blocked.
    var canInject: Bool {
        !isBusy && status == .connected && manager?.connection.status == .connected
    }
    var isTransitioning: Bool { isBusy || [.connecting, .disconnecting, .reasserting].contains(status) }
    var statusKey: String {
        switch status {
        case .connected: return "vpn.connected"
        case .connecting, .reasserting: return "vpn.connecting"
        case .disconnecting: return "vpn.disconnecting"
        case .invalid: return "vpn.not_configured"
        default: return "vpn.disconnected"
        }
    }
    private func extensionIdentifier() throws -> String {
        guard let url = Bundle.main.builtInPlugInsURL?.appendingPathComponent("AuroraVPN.appex"),
              let identifier = Bundle(url: url)?.bundleIdentifier else {
            throw AuroraVPNConfiguration.failure("The VPN extension is missing from this build.")
        }
        return identifier
    }
    func reload() async {
        guard !isBusy else { return }
        let current = generation
        do {
            let identifier = try extensionIdentifier()
            let all = try await AuroraVPNPreferences.all()
            guard current == generation, !isBusy else { return }
            manager = all.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == identifier }
            status = manager?.connection.status ?? .invalid
            if [.connected, .connecting, .reasserting].contains(status) { wantsConnection = true }
        } catch {
            if current == generation { errorMessage = "Read VPN preferences: " + AuroraVPNConfiguration.describe(error) }
        }
    }
    func connect(session: AuroraSessionStore) async {
        guard !isTransitioning, !isConnected, connecting == nil, revoking == nil else { return }
        generation += 1
        let current = generation
        isBusy = true; errorMessage = nil; wantsConnection = false
        let task = Task { await self.performConnect(session: session, current: current) }
        connecting = task
        await task.value
        if generation == current { connecting = nil; isBusy = false }
    }
    private func performConnect(session: AuroraSessionStore, current: Int) async {
        var stage = "Verify AURORA session"
        var attempt: NETunnelProviderManager?
        var grantID: String?
        do {
            try await session.authorize()
            try check(current, session)
            // The paid decision is taken in the guard, not in Swift state. The
            // server has just confirmed the session and the store sealed it, so
            // this passes only while both are true. A patched caller that skips
            // the line still cannot start a tunnel it did not ask for, because
            // the extension validates the same grant.
            stage = "Verify AURORA access"
            try AuroraAccess.require(UInt32(ZGAccessOpVPN))
            try check(current, session)
            stage = "Read VPN profile"
            let config = try AuroraVPNConfiguration.load()
            let identifier = try extensionIdentifier()
            stage = "Read VPN preferences"
            let all = try await AuroraVPNPreferences.all()
            try check(current, session)
            let selected = all.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == identifier } ?? NETunnelProviderManager()
            let oldID = (selected.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["accessGrantID"] as? String
            stage = "Share VPN authorization"
            let grant = try session.vpnGrant(profileDigest: config.digest)
            // A re-signed build can lack the shared Keychain group (-34018).
            // The grant is then carried in the provider configuration so the
            // extension can still start; the Keychain copy wins when present.
            try? access.save(grant)
            grantID = grant.id
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = identifier
            proto.serverAddress = "127.0.0.1"
            proto.disconnectOnSleep = false
            // Only non-secret references are placed in iOS preferences; the
            // fallback grant is a short-lived bearer token, not the license key.
            var providerConfiguration: [String: Any] = [
                "profileSHA256": config.digest,
                "accessGrantID": grant.id
            ]
            if let blob = try? JSONEncoder().encode(grant).base64EncodedString() {
                providerConfiguration["accessGrant"] = blob
            }
            proto.providerConfiguration = providerConfiguration
            selected.protocolConfiguration = proto
            selected.localizedDescription = config.name
            selected.isEnabled = true; selected.isOnDemandEnabled = false
            attempt = selected
            stage = "Save VPN configuration"
            try await AuroraVPNPreferences.save(selected)
            try check(current, session)
            stage = "Reload VPN configuration"
            try await AuroraVPNPreferences.load(selected)
            try check(current, session)
            if let oldID, oldID != grant.id { try? access.remove(id: oldID) }
            manager = selected
            stage = "Launch VPN extension"
            wantsConnection = true
            try selected.connection.startVPNTunnel()
            status = selected.connection.status
        } catch {
            if let grantID {
                try? access.remove(id: grantID)
                if let attempt {
                    try? await AuroraVPNPreferences.load(attempt)
                    if (attempt.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["accessGrantID"] as? String == grantID {
                        attempt.connection.stopVPNTunnel()
                        try? await AuroraVPNPreferences.remove(attempt)
                    }
                }
            }
            guard current == generation else { return }
            wantsConnection = false
            if !(error is CancellationError) {
                if let client = error as? AuroraClientError,
                   ["LICENSE_REQUIRED", "BINARY_MODIFIED"].contains(client.code) {
                    // Translated by the UI, not stitched onto a stage name.
                    errorMessage = client.code
                } else {
                    errorMessage = stage + ": " + AuroraVPNConfiguration.describe(error)
                }
            }
            status = manager?.connection.status ?? .invalid
        }
    }
    private func check(_ current: Int, _ session: AuroraSessionStore) throws {
        try Task.checkCancellation()
        guard current == generation, session.isAuthenticated else { throw CancellationError() }
    }
    func disconnect() {
        generation += 1; wantsConnection = false
        connecting?.cancel()
        manager?.connection.stopVPNTunnel()
        let observed = manager?.connection.status ?? .invalid
        status = [.connected, .connecting, .reasserting].contains(observed) ? .disconnecting : observed
        if let pending = connecting {
            Task { await pending.value; if revoking == nil { connecting = nil; isBusy = false } }
        } else { isBusy = false }
    }
    func revokeConfiguration() async {
        if let pending = revoking { await pending.value; return }
        generation += 1
        wantsConnection = false; isBusy = true
        try? access.removeAll()
        connecting?.cancel()
        manager?.connection.stopVPNTunnel()
        let pendingConnect = connecting
        let task = Task {
            // Wait for a pending preferences save to settle, then remove it too.
            await pendingConnect?.value
            self.connecting = nil
            do {
                let identifier = try self.extensionIdentifier()
                try await AuroraVPNPreferences.revoke(providerID: identifier, matchAnyGrant: true)
                self.manager = nil; self.status = .invalid
            } catch {
                self.errorMessage = "Remove VPN configuration: " + AuroraVPNConfiguration.describe(error)
                self.status = self.manager?.connection.status ?? .invalid
            }
        }
        revoking = task
        await task.value
        revoking = nil; isBusy = false
    }
    private func readDisconnectError(_ connection: NEVPNConnection) {
        let current = generation
        connection.fetchLastDisconnectError { [weak self] error in
            guard let error else { return }
            Task { @MainActor in
                guard let self, self.generation == current,
                      self.manager?.connection === connection, [.disconnected, .invalid].contains(self.status) else { return }
                self.errorMessage = "VPN disconnected: " + AuroraVPNConfiguration.describe(error)
            }
        }
    }
}

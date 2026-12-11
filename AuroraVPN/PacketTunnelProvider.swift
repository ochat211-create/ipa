import Foundation
import NetworkExtension
import Libbox
import os.log

private final class AuroraTunnelStartReply: @unchecked Sendable {
    private let lock = NSLock()
    private var completion: ((Error?) -> Void)?
    init(_ completion: @escaping (Error?) -> Void) { self.completion = completion }
    func finish(_ error: Error?) {
        lock.lock(); let callback = completion; completion = nil; lock.unlock()
        callback?(error)
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let serviceQueue = DispatchQueue(label: "AURORA.VPN.Service")
    private let queueKey = DispatchSpecificKey<Bool>()
    private var server: LibboxCommandServer?
    private lazy var platform = AuroraVPNPlatform(provider: self)
    private var configuration: String?
    private let settingsLock = NSLock()
    private var settings: NEPacketTunnelNetworkSettings?
    private var licenseTask: Task<Void, Never>?
    private var licenseDeadline: DispatchSourceTimer?
    private var authorization: AuroraVPNAuthorization?
    private var generation = 0
    private var startReply: AuroraTunnelStartReply?
    private let authorizer = AuroraVPNLicenseAuthorizer()

    /// Grant carried in the provider configuration when the shared Keychain
    /// group is unavailable (re-signed build without Keychain Sharing).
    private static func decodeGrant(_ raw: String?) -> AuroraVPNAccessGrant? {
        guard let raw, let data = Data(base64Encoded: raw),
              let grant = try? JSONDecoder().decode(AuroraVPNAccessGrant.self, from: data) else {
            return nil
        }
        return grant
    }

    override init() {
        LibboxPrepareCrashSignalHandlers()
        super.init()
        LibboxReinstallCrashSignalHandlers()
        serviceQueue.setSpecific(key: queueKey, value: true)
    }
    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let reply = AuroraTunnelStartReply(completionHandler)
        serviceQueue.async {
            self.generation += 1
            let current = self.generation
            self.licenseTask?.cancel(); self.licenseDeadline?.cancel()
            self.startReply?.finish(CancellationError()); self.startReply = reply
            var grantID: String?
            do {
                let config = try AuroraVPNConfiguration.load()
                guard let proto = self.protocolConfiguration as? NETunnelProviderProtocol,
                      proto.providerConfiguration?["profileSHA256"] as? String == config.digest else {
                    throw AuroraVPNConfiguration.failure("VPN configuration changed. Reconnect from AURORA.")
                }
                grantID = proto.providerConfiguration?["accessGrantID"] as? String
                guard let id = grantID, UUID(uuidString: id) != nil else { throw AuroraClientError("VPN_ACCESS_MISSING") }
                let fallback = Self.decodeGrant(proto.providerConfiguration?["accessGrant"] as? String)
                self.licenseTask = Task { [weak self] in
                    guard let self else { reply.finish(CancellationError()); return }
                    do {
                        let access = try await self.authorizer.authorize(
                            id: id, profileDigest: config.digest, fallback: fallback
                        )
                        try Task.checkCancellation()
                        try await self.startAuthorizedEngine(config, access: access, current: current)
                        try Task.checkCancellation()
                        reply.finish(nil)
                        await self.monitorLicense(access, current: current, immediately: false)
                    } catch is CancellationError { reply.finish(CancellationError()) }
                    catch { self.serviceQueue.async { self.rejectLicense(error, grantID: id, current: current, reply: reply) } }
                }
            } catch { self.rejectLicense(error, grantID: grantID, current: current, reply: reply) }
        }
    }
    private func startAuthorizedEngine(_ config: AuroraVPNConfiguration, access: AuroraVPNAuthorization, current: Int) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            serviceQueue.async {
                do {
                    guard current == self.generation else { throw CancellationError() }
                    try self.authorizer.requireStored(access)
                    guard access.session.expiresAt > Date() else { throw AuroraClientError("KEY_EXPIRED") }
                    try self.startEngine(config)
                    try self.authorizer.requireStored(access)
                    guard access.session.expiresAt > Date() else { throw AuroraClientError("KEY_EXPIRED") }
                    self.authorization = access
                    self.setLicenseDeadline(access, current: current)
                    continuation.resume()
                } catch { continuation.resume(throwing: error) }
            }
        }
    }
    private func monitorLicense(_ initial: AuroraVPNAuthorization, current: Int, immediately: Bool) async {
        var access = initial
        var checkNow = immediately
        do {
            while !Task.isCancelled {
                if !checkNow {
                    let interval = AuroraLicensePolicy.nextCheckInterval(session: access.session, now: Date())
                    if interval > 0 { try await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000)) }
                }
                checkNow = false
                try Task.checkCancellation()
                access = try await authorizer.refresh(access)
                try Task.checkCancellation()
                let refreshed = access
                serviceQueue.async {
                    guard current == self.generation else { return }
                    self.authorization = refreshed
                    self.setLicenseDeadline(refreshed, current: current)
                }
            }
        } catch is CancellationError { }
        catch {
            let id = access.grant.id
            serviceQueue.async { self.rejectLicense(error, grantID: id, current: current, reply: nil) }
        }
    }
    private func setLicenseDeadline(_ access: AuroraVPNAuthorization, current: Int) {
        licenseDeadline?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: serviceQueue)
        timer.schedule(deadline: .now() + max(0, access.session.expiresAt.timeIntervalSinceNow))
        timer.setEventHandler { [weak self] in
            self?.rejectLicense(AuroraClientError("KEY_EXPIRED"), grantID: access.grant.id, current: current, reply: nil)
        }
        licenseDeadline = timer
        timer.resume()
    }
    private func rejectLicense(_ error: Error, grantID: String?, current: Int, reply: AuroraTunnelStartReply?) {
        guard current == generation else { reply?.finish(CancellationError()); return }
        generation += 1
        licenseTask?.cancel(); licenseTask = nil
        licenseDeadline?.cancel(); licenseDeadline = nil
        authorization = nil
        if let grantID { try? authorizer.store.remove(id: grantID) }
        closeService()
        try? applyNetworkSettings(nil)
        let code = (error as? AuroraClientError)?.code ?? "VPN_AUTHORIZATION_FAILED"
        let failure = AuroraVPNConfiguration.failure("VPN authorization: " + code, underlying: error)
        reply?.finish(failure); startReply?.finish(failure); startReply = nil
        if let providerID = Bundle.main.bundleIdentifier {
            Task {
                do { try await AuroraVPNPreferences.revoke(providerID: providerID, grantID: grantID) }
                catch { os_log("VPN preference cleanup failed; code=%{public}ld", (error as NSError).code) }
            }
        }
        cancelTunnelWithError(failure)
    }
    private func startEngine(_ config: AuroraVPNConfiguration) throws {
        var stage = "Set up VPN engine"
        do {
            let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                   appropriateFor: nil, create: true)
                .appendingPathComponent("AURORA-VPN", isDirectory: true)
            let setup = LibboxSetupOptions()
            setup.basePath = base.path
            setup.workingPath = base.appendingPathComponent("Working", isDirectory: true).path
            setup.tempPath = base.appendingPathComponent("Temporary", isDirectory: true).path
            setup.logMaxLines = 300; setup.oomKillerEnabled = true
            setup.crashReportSource = "AuroraVPN"
            setup.appVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""
            setup.appMarketingVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
            var setupError: NSError?
            guard LibboxSetup(setup, &setupError), setupError == nil else { throw setupError ?? AuroraVPNConfiguration.failure(stage) }
            stage = "Validate VPN configuration"
            var checkError: NSError?
            guard LibboxCheckConfig(config.text, &checkError), checkError == nil else { throw checkError ?? AuroraVPNConfiguration.failure(stage) }
            stage = "Create VPN service"
            var error: NSError?
            guard let server = LibboxNewCommandServer(platform, platform, &error), error == nil else { throw error ?? AuroraVPNConfiguration.failure(stage) }
            self.server = server; configuration = config.text
            // The host uses NetworkExtension control; no libbox RPC socket is needed.
            stage = "Start VPN engine"
            try server.startOrReloadService(config.text, options: LibboxOverrideOptions())
        } catch { throw AuroraVPNConfiguration.failure(stage, underlying: error) }
    }
    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        serviceQueue.async {
            self.generation += 1
            self.licenseTask?.cancel(); self.licenseTask = nil
            self.licenseDeadline?.cancel(); self.licenseDeadline = nil
            self.authorization = nil
            self.startReply?.finish(CancellationError()); self.startReply = nil
            self.closeService()
            try? self.applyNetworkSettings(nil)
            completionHandler()
        }
    }
    override func sleep(completionHandler: @escaping () -> Void) {
        serviceQueue.async { self.server?.pause(); completionHandler() }
    }
    override func wake() {
        serviceQueue.async {
            self.server?.wake()
            if let access = self.authorization {
                let current = self.generation
                self.licenseTask?.cancel()
                self.licenseTask = Task { await self.monitorLicense(access, current: current, immediately: true) }
            }
        }
    }
    private func closeService() {
        if let server {
            do { try server.closeService() }
            catch { os_log("VPN close error; code=%{public}ld", (error as NSError).code) }
            server.close()
        }
        server = nil; configuration = nil
        platform.reset()
        settingsLock.lock(); settings = nil; settingsLock.unlock()
    }
    func applyNetworkSettings(_ value: NEPacketTunnelNetworkSettings?) throws {
        let semaphore = DispatchSemaphore(value: 0)
        var result: Error?
        setTunnelNetworkSettings(value) { error in result = error; semaphore.signal() }
        guard semaphore.wait(timeout: .now() + 20) == .success else { throw AuroraVPNConfiguration.failure("Timed out applying VPN network settings.") }
        if let result { throw result }
        settingsLock.lock(); settings = value; settingsLock.unlock()
    }
    func clearSystemDNSCache() {
        serviceQueue.async {
            self.settingsLock.lock(); let current = self.settings; self.settingsLock.unlock()
            guard let current else { return }
            self.reasserting = true
            defer { self.reasserting = false }
            do { try self.applyNetworkSettings(nil); try self.applyNetworkSettings(current) }
            catch { self.cancelTunnelWithError(error) }
        }
    }
    func reloadService() throws {
        let body = {
            guard let server = self.server, let config = self.configuration else { throw AuroraVPNConfiguration.failure("VPN service is not running.") }
            try server.startOrReloadService(config, options: LibboxOverrideOptions())
        }
        if DispatchQueue.getSpecific(key: queueKey) == true { try body() }
        else { try serviceQueue.sync(execute: body) }
    }
}

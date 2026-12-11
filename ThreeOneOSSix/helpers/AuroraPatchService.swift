import Foundation
import CryptoKit
import Combine

enum AuroraPatchService {
    static let filenames = AuroraFileTransaction.filenames
    private struct PayloadManifest: Decodable { let files: [String: String] }

    static func payloads() throws -> [String: Data] {
        guard let bytes = try? AuroraEmbeddedResources.data(for: "patch/manifest.json"),
              let manifest = try? JSONDecoder().decode(PayloadManifest.self, from: bytes),
              Set(manifest.files.keys) == Set(filenames) else { throw AuroraClientError("FILES_MISSING") }
        var result: [String: Data] = [:]
        for filename in filenames {
            guard let data = try? AuroraEmbeddedResources.data(for: "patch/" + filename) else {
                throw AuroraClientError("FILES_MISSING")
            }
            guard !data.isEmpty, manifest.files[filename] == AuroraFileTransaction.digest(data) else {
                throw AuroraClientError("FILES_INVALID")
            }
            if filename == "localConfig.json" {
                guard (try? JSONSerialization.jsonObject(with: data)) is [String: Any] else { throw AuroraClientError("FILES_INVALID") }
            }
            result[filename] = data
        }
        return result
    }

    /// Minimum OS for the patch flow and container backends.
    static var isSupported: Bool {
        ProcessInfo.processInfo.isOperatingSystemAtLeast(OperatingSystemVersion(majorVersion: 16, minorVersion: 0, patchVersion: 0))
    }

    static func backupRoot() throws -> URL {
        let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                               appropriateFor: nil, create: true)
            .appendingPathComponent("AURORA/FileBackups", isDirectory: true)
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        return base
    }
}

@MainActor
final class AuroraPatchStore: ObservableObject {
    @Published var selectedGame: AuroraGame = .global
    @Published private(set) var isBusy = false
    @Published var messageCode: String?
    @Published var hasError = false

    /// Key → game → inject. Resolves the game container through the sandbox
    /// backend, patches `<bundleID>/Documents`, then asks iOS to open the game.
    func inject(session: AuroraSessionStore, vpn: AuroraVPNManager) async {
        guard !isBusy else { return }
        isBusy = true; messageCode = nil; hasError = false
        defer { isBusy = false }
        let game = selectedGame
        do {
            try await AuroraInjectionGate.authorize(isConnected: { vpn.canInject }, authorizeSession: session.authorize)
            try await Task.detached(priority: .userInitiated) {
                let root = try AuroraPatchService.backupRoot()
                let payloads = try AuroraPatchService.payloads()
                try GameContainerResolver.install(game: game, payloads: payloads, backupRoot: root)
            }.value
            let accepted = openApplicationForBundleID(game.bundleID)
            messageCode = accepted ? "PATCH_DONE" : "LAUNCH_FAILED"
            hasError = !accepted
        } catch {
            messageCode = code(for: error)
            hasError = true
        }
    }
}

private extension AuroraPatchStore {
    /// Maps resolver and grant failures onto the codes the UI translates.
    func code(for error: Error) -> String {
        if let clientError = error as? AuroraClientError { return clientError.code }
        if let resolve = error as? GameContainerResolver.ResolveError {
            switch resolve {
            case .appNotInstalled: return "APP_NOT_FOUND"
            case .accessDenied: return "ACCESS_DENIED"
            case .unsupportedOS: return "OS_UNSUPPORTED"
            }
        }
        if error is GrantFailure { return "ACCESS_DENIED" }
        return "PATCH_FAILED"
    }
}

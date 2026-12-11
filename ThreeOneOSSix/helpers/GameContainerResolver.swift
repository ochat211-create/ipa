import Foundation

/// Resolves a game's on-device `Documents` directory through the active
/// container backend and runs the patch transaction under a writable grant.
///
/// Lives outside the `Aurora*.swift` files because the AURORA codec test
/// build forbids `ContainerStore`/`SandboxAccess` references there.
enum GameContainerResolver {
    enum ResolveError: Error, Equatable {
        case appNotInstalled
        case accessDenied
        case unsupportedOS
    }

    /// Absolute data container for the game. Resolving needs no grant; the
    /// MCM bridge resolves by bundle identifier.
    private static func container(for game: AuroraGame) throws -> String {
        guard let container = ContainerStore.resolveAppContainerPath(bundleID: game.bundleID),
              ContainerStore.isApplicationContainerPath(container) else {
            throw ResolveError.appNotInstalled
        }
        return container
    }

    /// Proves container access on the real target before any write, and
    /// keeps an access path alive for the write.
    ///
    /// The MCM lease is tried first: activating the container returns a
    /// sandbox extension that covers the whole container (Documents
    /// included), so the write no longer depends on the URL-building
    /// `bad_query` path. `bad_query` is the fallback when the daemon
    /// refuses to activate.
    private static func ensureAccess(game: AuroraGame, container: String) -> Bool {
        switch SandboxAccess.backend {
        case .kernel:
            if KernelExploit.hasSandboxAccess() { return true }
            return KernelExploit.run()
        case .badQuery, .worseQuery:
            if MCMActivateContainerPath(2, game.bundleID, false, nil) != nil { return true }
            log("patch: MCM activation refused; trying \(SandboxAccess.backend.displayName) grant")
            let handle = SandboxAccess.grant(path: container, writable: true)
            if handle < 0 {
                log("patch: \(SandboxAccess.backend.displayName) grant failed handle=\(handle) path=\(container)")
                return false
            }
            SandboxAccess.release(handle)
            return true
        case .unsupported:
            return false
        }
    }

    /// `<container>/Documents`, created under a container grant when the
    /// install has not produced it yet.
    private static func documentsDirectory(container: String) throws -> String {
        let documents = (container as NSString).appendingPathComponent("Documents")
        var isDirectory: ObjCBool = false
        if FileManager.default.fileExists(atPath: documents, isDirectory: &isDirectory),
           isDirectory.boolValue {
            return documents
        }

        try SandboxAccess.withGrant(directory: container, writable: true) {
            try FileManager.default.createDirectory(
                at: URL(fileURLWithPath: documents, isDirectory: true),
                withIntermediateDirectories: true
            )
        }
        var created: ObjCBool = false
        guard FileManager.default.fileExists(atPath: documents, isDirectory: &created),
              created.boolValue else {
            throw ResolveError.appNotInstalled
        }
        return documents
    }

    /// iOS 17/18: every container map (lsd's store, `containermanagerd`, the MCM
    /// metadata plists) sits outside the app sandbox, so nothing resolves until
    /// the kernel chain has escaped it. The chain is normally run at launch, but
    /// that attempt is refused when no session is sealed yet, and older builds
    /// relied on the resolver never running it - so a 17/18 device answered
    /// "game not installed" for a game that was installed.
    private static func ensureKernelAccess() -> Bool {
        if KernelExploit.hasSandboxAccess() { return true }
        log("patch: container access not active - running the kernel chain before resolving")
        _ = KernelExploit.run()
        return KernelExploit.hasSandboxAccess()
    }

    /// Resolve and keep "no access" apart from "not installed". Collapsing the
    /// two is what made the 17/18 failure look like a missing game.
    private static func resolveContainer(for game: AuroraGame) throws -> String {
        if let container = try? container(for: game) { return container }
        if SandboxAccess.backend == .kernel, !KernelExploit.hasSandboxAccess() {
            throw ResolveError.accessDenied
        }
        throw ResolveError.appNotInstalled
    }

    /// Resolve, prove access, grant, install. Every payload write stays inside
    /// `Documents`; `AuroraFileTransaction` owns backup and rollback.
    static func install(game: AuroraGame, payloads: [String: Data], backupRoot: URL) throws {
        guard SandboxAccess.backend != .unsupported else { throw ResolveError.unsupportedOS }

        if SandboxAccess.backend == .kernel {
            guard ensureKernelAccess() else { throw ResolveError.accessDenied }
            // Attempts that ran before the escape wrote negative caches (a
            // LaunchServices store miss is remembered for 24h, the metadata scan
            // for an hour). With access live they are stale, not evidence, and
            // leaving them in place is what kept 17/18 failing after Unlock.
            ContainerStore.resetLaunchServicesMissState()
        }

        let container: String
        do {
            container = try resolveContainer(for: game)
        } catch ResolveError.accessDenied {
            throw ResolveError.accessDenied
        } catch {
            // A grant that landed while the first pass was running: drop the
            // negative caches and look once more before answering.
            ContainerStore.resetLaunchServicesMissState()
            container = try resolveContainer(for: game)
        }
        guard ensureAccess(game: game, container: container) else { throw ResolveError.accessDenied }
        let documents = try documentsDirectory(container: container)
        try SandboxAccess.withGrant(directory: documents, writable: true) {
            try AuroraFileTransaction.install(
                game: game,
                payloads: payloads,
                folder: URL(fileURLWithPath: documents, isDirectory: true),
                backupRoot: backupRoot
            )
        }
    }
}

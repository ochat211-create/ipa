// language: Swift, file: AuroraAssetIntegrity.swift, target: iOS 16+, arm64
// Reports the state of the signed embedded-asset archive. The heavy check lives
// in AuroraEmbeddedResources (Ed25519 manifest + per-file SHA-256); this wrapper
// only turns its Result into a protection signal without duplicating the crypto.
import Foundation

enum AuroraAssetIntegrity {
    enum Result: Equatable {
        case unchecked
        case valid(count: Int)
        case invalid
    }

    private(set) static var lastResult: Result = .unchecked

    /// Verification is deferred until the first asset read in normal use; this
    /// forces it once at launch so the protection verdict is not blind.
    @discardableResult
    static func verify() -> Result {
        do {
            lastResult = .valid(count: try AuroraEmbeddedResources.verifiedCount())
        } catch {
            lastResult = .invalid
            log("protection: asset archive failed verification: \((error as NSError).localizedDescription)")
        }
        return lastResult
    }

    static var isIntact: Bool {
        if case .invalid = lastResult { return false }
        return true
    }
}

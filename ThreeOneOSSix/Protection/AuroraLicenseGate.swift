// language: Swift, file: AuroraLicenseGate.swift, target: iOS 16+, arm64
//
// Thin Swift face over the C licence gate.
//
// It exists so the rest of the app can keep asking a Swift question, while the
// answer is produced where the attacker has to work for it: Ed25519 in C, the
// policy in VM bytecode, and a token only the guard can mint. Nothing here
// decides anything — it moves strings across the boundary and holds the token.
import Foundation

enum AuroraLicenseGate {
    /// Token minted by `zg_gate_open_license` for this session. Zero means no
    /// usable grant has been seen yet.
    private static var token: ZGToken = 0
    private static let lock = NSLock()

    /// Runs the full C evaluation. Returns the verdict:
    ///   0 denied, 1 granted, 2 granted with grace (offline window).
    /// The token is stored only when the verdict is non-zero.
    @discardableResult
    static func evaluate(_ jws: String,
                         deviceKeyHash: String,
                         build: String,
                         nonce: String,
                         now: Date = Date()) -> Int32 {
        let stamp = Int64(now.timeIntervalSince1970)
        let minted = jws.withCString { jwsPointer in
            deviceKeyHash.withCString { devicePointer in
                build.withCString { buildPointer in
                    nonce.withCString { noncePointer in
                        zg_gate_open_license(jwsPointer, devicePointer, buildPointer,
                                             noncePointer, stamp)
                    }
                }
            }
        }
        lock.lock()
        token = minted
        lock.unlock()
        return zg_gate_license_verdict()
    }

    /// True when a grant verified earlier in this process still checks out.
    /// Re-derives the token, so a caller that stubbed its own boolean cannot
    /// make this say yes.
    static var hasGrant: Bool {
        lock.lock()
        let held = token
        lock.unlock()
        guard held != 0 else { return false }
        return zg_gate_check_license(held)
    }

    /// Verdict of the last evaluation, without re-running the checks.
    static var lastVerdict: Int32 { zg_gate_license_verdict() }

    static func reset() {
        lock.lock()
        token = 0
        lock.unlock()
    }
}

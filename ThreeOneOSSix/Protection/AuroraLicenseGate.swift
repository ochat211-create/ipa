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

/// Session seal over the server-issued licence.
///
/// The licence answer comes from the server: activate and heartbeat hand back an
/// opaque token that only the server can extend. Before this, nothing in C ever
/// saw that answer — every paid call site asked `isAuthenticated`, so patching
/// one property opened every protection-relevant feature without a key.
///
/// `stamp` is called by the session store right after the server says yes.
/// `require` then asks the guard for an operation token; the guard mints one only
/// while the seal is live, unexpired, and freshly refreshed. A caller that
/// returns `true` on its own never produces a stamp, so it never gets a token.
enum AuroraAccess {
    /// Records a server-confirmed session inside the guard. Returns false when
    /// the guard refuses to seal (expired session, empty token, guard tripped).
    @discardableResult
    static func stamp(_ session: AuroraLicenseSession, hwid: String) -> Bool {
        let expiry = Int64(session.expiresAt.timeIntervalSince1970)
        let sealed = session.token.withCString { token in
            hwid.withCString { device in
                AuroraProtectionCenter.buildDigest.withCString { build in
                    zg_access_stamp(token, device, build, expiry)
                }
            }
        }
        if sealed {
            // The guard's seal is what unlocks the paid capabilities, including
            // the kernel chain. It is created after login, so listeners that
            // deferred their first attempt (AppState's auto-run) get a chance
            // now instead of waiting for the user to find the Unlock screen.
            NotificationCenter.default.post(name: .auroraSealLive, object: nil)
        }
        return sealed
    }

    /// Drops the seal. Sign-out, key rejection, session expiry.
    static func clear() { zg_access_clear() }

    /// 0 no session, 1 live, 2 seal present but the session has expired.
    static var state: Int32 { zg_access_state() }

    /// Cheap read for the root view: a live, unexpired session seal.
    static var isUnlocked: Bool { zg_access_state() == ZGAccessLive }

    /// Seconds left on the sealed session, 0 when there is none.
    static var remaining: Int64 { zg_access_remaining() }

    /// Authoritative check for one paid operation.
    ///
    /// A live seal that the guard still refuses means the process is the reason,
    /// not the key, so the two cases get different codes.
    static func require(_ op: UInt32) throws {
        if zg_access_allow(op) { return }
        throw AuroraClientError(isUnlocked ? "BINARY_MODIFIED" : "LICENSE_REQUIRED")
    }

    /// Boolean form for call sites that report failure instead of throwing.
    static func allows(_ op: UInt32) -> Bool { zg_access_allow(op) }
}

extension Notification.Name {
    /// Posted once a server-confirmed session is sealed inside the guard. Callers
    /// that deferred their first paid attempt until a session existed listen for
    /// it; today that is `AppState`'s kernel auto-run, which has to happen after
    /// login rather than at launch.
    static let auroraSealLive = Notification.Name("AuroraGuardSealLive")
}

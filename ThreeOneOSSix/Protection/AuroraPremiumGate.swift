// language: Swift, file: AuroraPremiumGate.swift, target: iOS 16+, arm64
// One gate for every premium operation: injection, licence-bearing API calls,
// VPN grant. It combines the offline verdict, App Attest, the signed grant, the
// server version floor and StoreKit entitlement. Server responses are final; the
// local checks only spare a round trip and make a stripped build visible.
import Foundation

actor AuroraPremiumGate {
    static let shared = AuroraPremiumGate()

    struct Lease {
        let expiresAt: Date
        let nonce: String
    }

    enum Decision: Equatable {
        case allowed
        case allowedDegraded(reason: String)
        case refused(reason: String)
    }

    private var lease: Lease?
    private var attestationKeyID: String?
    private var minimumVersion: String?
    private(set) var lastDecision: Decision = .allowed

    /// Called once per launch after activation. Requests the server challenge,
    /// performs App Attest when supported, and stores the signed grant.
    func refreshLease(sessionToken: String, hwid: String) async -> Decision {
        guard AuroraProtectionCenter.allowsPremiumWork else {
            return finish(.refused(reason: "BINARY_MODIFIED"))
        }

        do {
            let key = try AuroraDeviceKey.ensure()
            let keyHash = auroraDeviceKeyHash(key)
            let nonce = auroraNonce()

            var body: [String: String] = [
                "hwid": hwid, "nonce": nonce, "device_key": keyHash,
                "build": AuroraProtectionCenter.buildDigest,
                "watermark": AuroraProtectionCenter.watermark,
            ]
            if await AuroraAttestation.shared.isSupported {
                let keyID = try await AuroraAttestation.shared.register(
                    challenge: Data(nonce.utf8))
                attestationKeyID = keyID
                body["attest_key"] = keyID
            }

            let data = try await Server.authenticatedPost("/lease", body: body,
                                                          token: sessionToken)
            struct Response: Decodable {
                let token: String
                let minimum_version: String?
            }
            let response = try JSONDecoder().decode(Response.self, from: data)
            // The grant is checked in C: Ed25519 against the pinned trust key,
            // then the entitlement policy running as VM bytecode. The verdict
            // comes back with a token only the guard can mint, so patching this
            // method to skip the call removes the lease but cannot fabricate one.
            let verdict = AuroraLicenseGate.evaluate(response.token,
                                                     deviceKeyHash: keyHash,
                                                     build: AuroraProtectionCenter.buildDigest,
                                                     nonce: nonce)
            // 1 granted, 2 granted with grace inside the offline window, 0 denied.
            guard verdict > 0 else {
                throw AuroraClientError("INVALID_LICENSE_TOKEN")
            }
            let claims = try JSONDecoder().decode(AuroraLicenseToken.Claims.self,
                                                 from: decodedPayload(response.token))
            lease = Lease(expiresAt: Date(timeIntervalSince1970: TimeInterval(claims.exp)), nonce: nonce)
            minimumVersion = response.minimum_version
            if let floor = response.minimum_version {
                try enforceVersionFloor(floor)
            }
            let degraded = AuroraProtectionCenter.verdict != .clean
            return finish(degraded
                ? .allowedDegraded(reason: "PROTECTION_DEGRADED")
                : .allowed)
        } catch {
            if let client = error as? AuroraClientError, client.code == "UPDATE_REQUIRED" {
                return finish(.refused(reason: "UPDATE_REQUIRED"))
            }
            // A reachable server rejection is final; a transport failure keeps
            // the previous lease so offline use survives.
            if error is URLError, let lease, lease.expiresAt > Date() {
                return finish(.allowedDegraded(reason: "OFFLINE_LEASE"))
            }
            return finish(.refused(reason: "LEASE_UNAVAILABLE"))
        }
    }

    /// Cheap pre-flight before a premium call. The flow is a flattened state
    /// machine: one `switch`, no early `guard` chain, so the decision order is
    /// not readable as nested branches. Expired lease is refreshed by the
    /// caller, not here.
    func authorize() -> Decision {
        enum Step { case enter, threat, lease, expiry, allow, refuse(String) }
        var step = Step.enter
        while true {
            switch step {
            case .enter:
                step = .threat
            case .threat:
                // The token comes from the C gate. Whatever a patched caller
                // returns, it cannot mint one, so the check below is the part
                // that actually holds.
                let token = zg_gate_open(UInt32(ZGGateOpPremium))
                let verified = token != 0 && zg_gate_check(UInt32(ZGGateOpPremium), token)
                step = (verified && AuroraProtectionCenter.verdict != .compromised)
                    ? .lease : .refuse("BINARY_MODIFIED")
            case .lease:
                // A lease is not enough on its own: the C gate must still hold a
                // token minted when the grant was evaluated.
                step = (lease == nil || !AuroraLicenseGate.hasGrant)
                    ? .refuse("NO_LEASE") : .expiry
            case .expiry:
                step = lease!.expiresAt > Date() ? .allow : .refuse("LEASE_EXPIRED")
            case .allow:
                return finish(.allowed)
            case .refuse(let reason):
                return finish(.refused(reason: reason))
            }
        }
    }

    /// Server-authoritative version floor. A device below the floor is refused
    /// premium work but still opens the app and its restore paths.
    func enforceVersionFloor(_ floor: String) throws {
        guard AppVersionComparison.isNewer(floor, than: AppInfo.appVersion) else { return }
        throw AuroraClientError("UPDATE_REQUIRED")
    }

    var isBelowVersionFloor: Bool {
        guard let minimumVersion else { return false }
        return AppVersionComparison.isNewer(minimumVersion, than: AppInfo.appVersion)
    }

    var attestationRegistered: Bool { attestationKeyID != nil }

    private func finish(_ decision: Decision) -> Decision {
        lastDecision = decision
        return decision
    }

    private func decodedPayload(_ jws: String) -> Data {
        let parts = jws.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return Data() }
        let value = String(parts[1]).replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        return Data(base64Encoded: value + String(repeating: "=", count: (4 - value.count % 4) % 4)) ?? Data()
    }
}

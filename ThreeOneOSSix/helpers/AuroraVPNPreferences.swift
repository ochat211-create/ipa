import Foundation
import NetworkExtension

enum AuroraVPNPreferences {
    static func all() async throws -> [NETunnelProviderManager] {
        try await withCheckedThrowingContinuation { continuation in
            NETunnelProviderManager.loadAllFromPreferences { values, error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume(returning: values ?? []) }
            }
        }
    }
    static func save(_ value: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            value.saveToPreferences { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            }
        }
    }
    static func load(_ value: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            value.loadFromPreferences { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            }
        }
    }
    static func remove(_ value: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            value.removeFromPreferences { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            }
        }
    }
    static func revoke(providerID: String, grantID: String? = nil, matchAnyGrant: Bool = false) async throws {
        var firstError: Error?
        for value in try await all() {
            guard let proto = value.protocolConfiguration as? NETunnelProviderProtocol,
                  proto.providerBundleIdentifier == providerID,
                  matchAnyGrant || proto.providerConfiguration?["accessGrantID"] as? String == grantID else { continue }
            value.connection.stopVPNTunnel()
            value.isEnabled = false
            value.isOnDemandEnabled = false
            do { try await remove(value) }
            catch {
                // If iOS rejects removal, try to leave this owned profile disabled.
                try? await save(value)
                if firstError == nil { firstError = error }
            }
        }
        if let firstError { throw firstError }
    }
}

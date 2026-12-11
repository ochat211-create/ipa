import Foundation

/// Check again after asynchronous license validation: a tunnel may disconnect
/// while the server is replying. No protected work starts on a stale decision.
@MainActor
enum AuroraInjectionGate {
    static func authorize(isConnected: () -> Bool, authorizeSession: () async throws -> Void) async throws {
        guard isConnected() else { throw AuroraClientError("VPN_REQUIRED") }
        try await authorizeSession()
        // Injection is the paid operation. The guard mints this token only while
        // a server-confirmed session is sealed, so removing the session check in
        // Swift does not by itself authorise a patch.
        #if AURORA_GUARD
        try AuroraAccess.require(UInt32(ZGAccessOpPremium))
        #endif
        guard isConnected() else { throw AuroraClientError("VPN_REQUIRED") }
    }
}

/// Registered in AuroraManager migration 004. This identity is compiled into
/// both executables and does not come from editable bundle metadata.
/// It is a release identifier, not cryptographic binary attestation.
enum AuroraIPARelease {
    static let id = "9c3df896-5f13-43ea-a135-1f9e53a7bf92"
    static let version = "1.1"
}

enum AuroraGame: String, CaseIterable, Identifiable, Codable {
    case global, india, vietnam

    var id: String { rawValue }
    var name: String {
        switch self {
        case .global: return "Free Fire Global"
        case .india: return "Free Fire India"
        case .vietnam: return "Free Fire VN"
        }
    }
    var bundleID: String {
        switch self {
        case .global: return "com.dts.freefireth"
        case .india: return "com.garena.game.ffi"
        case .vietnam: return "com.garena.ffvn"
        }
    }
    var artwork: String {
        switch self {
        case .global: return "freefire-global"
        case .india: return "freefire-india"
        case .vietnam: return "freefire-vn"
        }
    }
    var region: String {
        switch self {
        case .global: return "GL"
        case .india: return "IN"
        case .vietnam: return "VN"
        }
    }

    /// UUIDv5(NAMESPACE_DNS, "aurora.ios.patch." + bundleID).
    var projectID: UUID {
        switch self {
        case .global: return UUID(uuidString: "a1bb4626-7278-5bf7-b976-e3145571d01a")!
        case .india: return UUID(uuidString: "30bb72a8-024a-50c4-9786-048b4c5d36b6")!
        case .vietnam: return UUID(uuidString: "3996e61b-a11b-563b-93b1-925883ba7b49")!
        }
    }
}

struct AuroraClientError: Error, Equatable {
    let code: String
    init(_ code: String) { self.code = code }
}

struct AuroraLicenseEnvelope: Decodable {
    let success: Bool
    let code: String
    let data: AuroraLicenseData?

    enum CodingKeys: String, CodingKey { case success, code, data }
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        success = try values.decode(Bool.self, forKey: .success)
        code = try values.decode(String.self, forKey: .code)
        // Error data has a different shape (e.g. maintenance expiry).
        data = success && code == "LICENSE_VALID" ? try values.decodeIfPresent(AuroraLicenseData.self, forKey: .data) : nil
    }
}

struct AuroraLicenseData: Decodable {
    let status: String
    let plan: String
    let expiresAt: String
    let remainingSeconds: Int
    let sessionToken: String?
    let sessionExpiresAt: String
    let ipaReleaseID: String?
    let ipaVersion: String?
    let requestProtocol: Int?
    let licenseReceipt: String?

    enum CodingKeys: String, CodingKey {
        case status, plan
        case expiresAt = "expires_at"
        case remainingSeconds = "remaining_seconds"
        case sessionToken = "session_token"
        case sessionExpiresAt = "session_expires_at"
        case ipaReleaseID = "ipa_release_id"
        case ipaVersion = "ipa_version"
        case requestProtocol = "request_protocol"
        case licenseReceipt = "license_receipt"
    }
}

struct AuroraLicenseSession: Equatable, Sendable {
    let token: String
    let plan: String
    let expiresAt: Date
    let sessionExpiresAt: Date

    static func parse(
        _ envelope: AuroraLicenseEnvelope,
        previousToken: String? = nil,
        now: Date = Date()
    ) throws -> AuroraLicenseSession {
        guard envelope.success, envelope.code == "LICENSE_VALID", let data = envelope.data else {
            throw AuroraClientError(envelope.code)
        }
        guard data.ipaReleaseID == AuroraIPARelease.id, data.ipaVersion == AuroraIPARelease.version,
              data.status == "active", data.remainingSeconds > 0,
              let expiry = parseDate(data.expiresAt), expiry > now,
              let sessionExpiry = parseDate(data.sessionExpiresAt), sessionExpiry > now,
              sessionExpiry <= expiry,
              let token = data.sessionToken ?? previousToken,
              !token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw AuroraClientError("INVALID_RESPONSE")
        }
        return AuroraLicenseSession(token: token, plan: data.plan, expiresAt: expiry, sessionExpiresAt: sessionExpiry)
    }

    static func parseDate(_ string: String) -> Date? {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = formatter.date(from: string) { return date }
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.date(from: string)
    }
}

enum AuroraLicensePolicy {
    static func countdown(expiresAt: Date, now: Date, daySuffix: String) -> String {
        let seconds = max(0, Int(ceil(expiresAt.timeIntervalSince(now))))
        let clock = String(format: "%02lld:%02lld:%02lld", Int64(seconds % 86400 / 3600), Int64(seconds % 3600 / 60), Int64(seconds % 60))
        return seconds >= 86400 ? String(seconds / 86400) + daySuffix + " " + clock : clock
    }

    static func forgetSavedKey(for code: String) -> Bool {
        ["INVALID_KEY_FORMAT", "INVALID_KEY", "KEY_EXPIRED", "KEY_BANNED", "KEY_PAUSED", "KEY_DELETED", "HWID_MISMATCH"].contains(code)
    }

    static func nextCheckInterval(session: AuroraLicenseSession, now: Date) -> TimeInterval {
        max(0, min(30, session.expiresAt.timeIntervalSince(now), max(1, session.sessionExpiresAt.timeIntervalSince(now) - 15)))
    }

    static func normalizedKey(_ value: String) throws -> String {
        let key = value.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard key.utf8.count == 17,
              key.utf8.allSatisfy({ (65...90).contains($0) || (48...57).contains($0) }) else {
            throw AuroraClientError("INVALID_KEY_FORMAT")
        }
        return key
    }
}

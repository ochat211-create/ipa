// language: Swift, file: AuroraAttestation.swift, target: iOS 16+, arm64
// App Attest client. The entitlement com.apple.developer.devicecheck.appattest-
// environment must be present; when a sideloading signer strips it, isSupported
// is false and the gate falls back to the device key alone.
import Foundation
import DeviceCheck
import CryptoKit

actor AuroraAttestation {
    static let shared = AuroraAttestation()

    private let service = DCAppAttestService.shared
    private let keyTag = "com.aurora.ios.attest-key-id"
    private var inFlight = false

    var isSupported: Bool { service.isSupported }

    private var storedKeyID: String? {
        get {
            guard let data = Keychain.data(service: keyTag) else { return nil }
            return String(data: data, encoding: .utf8)
        }
        set {
            if let newValue { Keychain.save(Data(newValue.utf8), service: keyTag) }
            else { Keychain.remove(service: keyTag) }
        }
    }

    /// Registers a hardware-backed attestation object with the server.
    /// `challenge` is the server nonce; the client hashes it for Apple.
    func register(challenge: Data) async throws -> String {
        guard service.isSupported else { throw AttestationError.unsupported }
        guard !inFlight else { throw AttestationError.busy }
        inFlight = true
        defer { inFlight = false }

        var keyID = storedKeyID
        if keyID == nil {
            keyID = try await service.generateKey()
            storedKeyID = keyID
        }
        guard let keyID else { throw AttestationError.unsupported }

        let clientHash = Data(SHA256.hash(data: challenge))
        let attestation = try await service.attestKey(keyID, clientDataHash: clientHash)
        let body: [String: String] = [
            "key_id": keyID,
            "attestation": attestation.base64EncodedString(),
        ]
        try await Server.post("/attest", body: body)
        return keyID
    }

    /// Per-request assertion. `payload` is the canonical request body bytes;
    /// the server verifies the counter monotonically.
    func assert(payload: Data) async throws -> String {
        guard service.isSupported, let keyID = storedKeyID else { throw AttestationError.unsupported }
        let hash = Data(SHA256.hash(data: payload))
        let assertion = try await service.generateAssertion(keyID, clientDataHash: hash)
        return assertion.base64EncodedString()
    }

    enum AttestationError: Error {
        case unsupported
        case busy
    }

    private enum Keychain {
        static func query(_ service: String) -> [String: Any] {
            [kSecClass as String: kSecClassGenericPassword,
             kSecAttrService as String: service,
             kSecAttrAccount as String: "value"]
        }
        static func data(service: String) -> Data? {
            var q = query(service)
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess else { return nil }
            return item as? Data
        }
        static func save(_ data: Data, service: String) {
            let attrs: [String: Any] = [kSecValueData as String: data,
                                        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
            if SecItemUpdate(query(service) as CFDictionary, attrs as CFDictionary) == errSecItemNotFound {
                SecItemAdd(query(service).merging(attrs) { _, new in new } as CFDictionary, nil)
            }
        }
        static func remove(service: String) { SecItemDelete(query(service) as CFDictionary) }
    }
}

/// Minimal transport shared by the protection layer. The licence client keeps
/// its own session and redirect policy; this one only carries attestation and
/// policy probes.
enum Server {
    static var baseURL: URL { URL(string: AuroraObfuscatedConstants.protectionBaseURL)! }
    static let transport: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        return URLSession(configuration: configuration,
                          delegate: AuroraRedirectPolicy(), delegateQueue: nil)
    }()

    @discardableResult
    static func post(_ path: String, body: [String: String]) async throws -> Data {
        try await send(path, body: body, token: nil)
    }

    @discardableResult
    static func authenticatedPost(_ path: String, body: [String: String],
                                  token: String) async throws -> Data {
        try await send(path, body: body, token: token)
    }

    private static func send(_ path: String, body: [String: String],
                             token: String?) async throws -> Data {
        var request = URLRequest(url: baseURL.appendingPathComponent(path))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await transport.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        guard (200..<300).contains(http.statusCode) else {
            struct Envelope: Decodable { let code: String }
            let code = (try? JSONDecoder().decode(Envelope.self, from: data))?.code
            throw AuroraClientError(code ?? "HTTP_\(http.statusCode)")
        }
        return data
    }
}

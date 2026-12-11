import Foundation
import CFNetwork
import CryptoKit
import Security
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

final class AuroraRedirectPolicy: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        // Never forward license credentials to a redirected endpoint.
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        AuroraNetworkGuard.handle(challenge, completion: completionHandler)
    }
}

/// Contract: /root/AuroraManager/docs/INTEGRATION_CONTRACT.md and
/// backend/services/licenseApiService.js, inspected 2026-12-10.
struct AuroraLicenseClient {
    let baseURL: URL
    let transport: URLSession
    let receiptVerifier: AuroraLicenseReceiptVerifier

    /// In the app target the endpoint comes from the C gate's sealed table, so
    /// the licence host never appears in `strings`. The literal branch only
    /// exists for the standalone Swift test build, which compiles this file
    /// without the bridging header and therefore has no `zg_sealed`.
    static var defaultBaseURL: URL {
        #if AURORA_GUARD
        let raw = String(cString: zg_sealed(UInt32(ZGSealedLicenseURL.rawValue)))
        #else
        let raw = "https://43-156-44-219.sslip.io/api/v1/ipa/v2/license"
        #endif
        return URL(string: raw) ?? URL(string: "https://invalid.local/api/v1/ipa/v2/license")!
    }

    init(
        baseURL: URL = AuroraLicenseClient.defaultBaseURL,
        transport: URLSession? = nil,
        receiptVerifier: AuroraLicenseReceiptVerifier = AuroraLicenseReceiptVerifier()
    ) {
        self.baseURL = baseURL
        self.transport = transport ?? URLSession(configuration: .ephemeral, delegate: AuroraRedirectPolicy(), delegateQueue: nil)
        self.receiptVerifier = receiptVerifier
    }

    func authenticate(key: String, hwid: String, validateOnly: Bool = false) async throws -> AuroraLicenseSession {
        let normalized = try AuroraLicensePolicy.normalizedKey(key)
        return try await authorizedRequest(validateOnly ? "validate" : "activate", body: [
            "key": normalized,
            "hwid": hwid,
            "release_id": AuroraIPARelease.id,
            "version": AuroraIPARelease.version,
            "platform": "ios"
        ], hwid: hwid)
    }

    func heartbeat(session: AuroraLicenseSession, hwid: String) async throws -> AuroraLicenseSession {
        return try await authorizedRequest("heartbeat", body: ["hwid": hwid, "platform": "ios",
            "release_id": AuroraIPARelease.id, "version": AuroraIPARelease.version], token: session.token, hwid: hwid)
    }

    func logout(token: String) async throws {
        let data = try await request("logout", body: [:], token: token)
        guard let envelope = try? JSONDecoder().decode(AuroraLicenseEnvelope.self, from: data) else { throw AuroraClientError("INVALID_RESPONSE") }
        guard envelope.success, envelope.code == "LOGGED_OUT" else {
            throw AuroraClientError(envelope.code)
        }
    }

    private func authorizedRequest(_ endpoint: String, body: [String: String], token: String? = nil, hwid: String) async throws -> AuroraLicenseSession {
        struct Challenge: Decodable {
            struct Value: Decodable { let nonce: String; let expires_in: Int; let request_protocol: Int }
            let code: String; let data: Value
        }
        var challengeBody = body
        challengeBody["action"] = endpoint
        let bytes = try await request("challenge", body: challengeBody, token: token)
        guard let challenge = try? JSONDecoder().decode(Challenge.self, from: bytes), challenge.code == "CHALLENGE",
              challenge.data.request_protocol == 2, (1...60).contains(challenge.data.expires_in),
              challenge.data.nonce.utf8.count == 64,
              challenge.data.nonce.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { throw AuroraClientError("INVALID_RESPONSE") }
        var requestBody = body
        requestBody["request_nonce"] = challenge.data.nonce
        let response = try await request(endpoint, body: requestBody, token: token)
        guard let envelope = try? JSONDecoder().decode(AuroraLicenseEnvelope.self, from: response), let license = envelope.data,
              let acceptedToken = license.sessionToken ?? token else { throw AuroraClientError("INVALID_RESPONSE") }
        try receiptVerifier.verify(license, token: acceptedToken, hwid: hwid, nonce: challenge.data.nonce)
        return try AuroraLicenseSession.parse(envelope, previousToken: token)
    }

    private func request(_ endpoint: String, body: [String: String], token: String? = nil) async throws -> Data {
        guard baseURL.scheme == "https" else { throw AuroraClientError("HTTPS_REQUIRED") }
        var request = URLRequest(url: baseURL.appendingPathComponent(endpoint))
        request.httpMethod = "POST"
        request.timeoutInterval = 20
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await transport.data(for: request)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw AuroraClientError("NETWORK_ERROR")
        }
        guard let http = response as? HTTPURLResponse else { throw AuroraClientError("INVALID_RESPONSE") }
        struct Outcome: Decodable { let success: Bool; let code: String }
        guard let envelope = try? JSONDecoder().decode(Outcome.self, from: data) else {
            throw AuroraClientError(http.statusCode == 429 ? "RATE_LIMITED" : "INVALID_RESPONSE")
        }
        guard (200..<300).contains(http.statusCode), envelope.success else {
            throw AuroraClientError(envelope.code)
        }
        return data
    }
}

enum AuroraNetworkGuard {
    private(set) static var lastMismatch = false
    private static let pinService = "com.aurora.ios.trust-pin"

    // MARK: - Proxy

    /// True when the system proxy settings name an HTTP or HTTPS proxy, or a
    /// proxy environment variable is present.
    static var proxyActive: Bool {
        if let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] {
            if settings["HTTPProxy"] as? String != nil || settings["HTTPSProxy"] as? String != nil {
                return true
            }
            if let keys = settings["__SCOPED__"] as? [String: Any] {
                for value in keys.values {
                    guard let entry = value as? [String: Any] else { continue }
                    if entry["HTTPProxy"] != nil || entry["HTTPSProxy"] != nil { return true }
                }
            }
        }
        for key in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"] {
            if key.withCString({ getenv($0) }) != nil { return true }
        }
        return false
    }

    // MARK: - Pinning

    private static func storedPin(host: String) -> Data? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: pinService,
            kSecAttrAccount as String: host,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
        return item as? Data
    }

    private static func storePin(_ pin: Data, host: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: pinService,
            kSecAttrAccount as String: host,
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: pin,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        if SecItemUpdate(query as CFDictionary, attributes as CFDictionary) == errSecItemNotFound {
            SecItemAdd(query.merging(attributes) { _, new in new } as CFDictionary, nil)
        }
    }

    private static func leafPublicKeyHash(_ trust: SecTrust) -> Data? {
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = chain.first,
              let key = SecCertificateCopyKey(leaf),
              let raw = SecKeyCopyExternalRepresentation(key, nil) as Data? else { return nil }
        return Data(SHA256.hash(data: raw))
    }

    // MARK: - Certificate pins

    /// SHA-256 of every certificate in the presented chain, lowercase hex.
    private static func chainHashes(_ trust: SecTrust) -> [String] {
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate] else { return [] }
        return chain.compactMap { certificate in
            let der = SecCertificateCopyData(certificate) as Data
            return SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
        }
    }

    /// Pins written by `scripts/pin_certificates.py` at packaging time.
    ///
    /// The previous version was trust-on-first-use only: it stored whatever key
    /// the first connection presented and flagged a change afterwards, which
    /// means the one connection an attacker needs is the one that gets pinned.
    /// A host with a real list of certificate hashes gets a hard check instead.
    /// The list carries the whole chain (leaf, intermediate, root), so a
    /// certificate rotation inside the same CA keeps working.
    private static var pinnedConfiguration: (host: String, hashes: Set<String>)? {
        guard let host = Bundle.main.object(forInfoDictionaryKey: "AuroraPinHost") as? String,
              !host.isEmpty,
              let list = Bundle.main.object(forInfoDictionaryKey: "AuroraPinSHA256") as? [String],
              !list.isEmpty else { return nil }
        return (host.lowercased(), Set(list.map { $0.lowercased() }))
    }

    /// Server-trust challenge handler shared by every protected session.
    static func handle(_ challenge: URLAuthenticationChallenge,
                       completion: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completion(.performDefaultHandling, nil)
            return
        }
        var error: CFError?
        guard SecTrustEvaluateWithError(trust, &error) else {
            completion(.cancelAuthenticationChallenge, nil)
            return
        }

        let host = challenge.protectionSpace.host
        if let pinned = pinnedConfiguration, pinned.host == host.lowercased() {
            let presented = chainHashes(trust)
            guard presented.contains(where: pinned.hashes.contains) else {
                lastMismatch = true
                completion(.cancelAuthenticationChallenge, nil)
                return
            }
            completion(.useCredential, URLCredential(trust: trust))
            return
        }

        guard let pin = leafPublicKeyHash(trust) else {
            completion(.performDefaultHandling, nil)
            return
        }
        if let known = storedPin(host: host), known != pin {
            lastMismatch = true
            storePin(pin, host: host)
        } else if storedPin(host: host) == nil {
            storePin(pin, host: host)
        }
        completion(.useCredential, URLCredential(trust: trust))
    }
}

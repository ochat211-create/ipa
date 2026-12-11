import Foundation
import CryptoKit

/// Synthetic signing material is generated per test process and never used by
/// production clients, release manifests or AuroraManager production.
enum LicenseProofFixture {
    static let key = Curve25519.Signing.PrivateKey()
    static let keyID = "synthetic-fixture"
    static let nonce = String(repeating: "a", count: 64)
    static var verifier: AuroraLicenseReceiptVerifier {
        AuroraLicenseReceiptVerifier(keyID: keyID, publicKey: key.publicKey.rawRepresentation)
    }
    static func body(_ request: URLRequest) -> Data {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { return Data() }
        stream.open(); defer { stream.close() }
        var data = Data(), buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            if count <= 0 { break }
            data.append(contentsOf: buffer.prefix(count))
        }
        return data
    }
    static func challenge() -> Data {
        try! JSONSerialization.data(withJSONObject: ["success": true, "code": "CHALLENGE", "data": ["nonce": nonce, "expires_in": 60, "request_protocol": 2]])
    }
    static func signed(_ response: Data, request: URLRequest, body: Data) -> Data {
        guard var envelope = try? JSONSerialization.jsonObject(with: response) as? [String: Any],
              envelope["success"] as? Bool == true, envelope["code"] as? String == "LICENSE_VALID",
              var value = envelope["data"] as? [String: Any],
              let input = try? JSONSerialization.jsonObject(with: body) as? [String: String],
              let hwid = input["hwid"], let nonce = input["request_nonce"],
              let expiry = value["session_expires_at"] as? String,
              let expires = AuroraLicenseSession.parseDate(expiry),
              let token = value["session_token"] as? String ?? request.value(forHTTPHeaderField: "Authorization")?.replacingOccurrences(of: "Bearer ", with: "") else { return response }
        let header = ["alg": "EdDSA", "typ": "JWT", "kid": keyID]
        let claims: [String: Any] = [
            "iss": "aurora-manager", "aud": "com.aurora.ios", "request_protocol": 2,
            "ipa_release_id": value["ipa_release_id"] ?? "", "ipa_version": value["ipa_version"] ?? "",
            "session_sha256": AuroraLicenseReceiptVerifier.digest(token), "hwid_sha256": AuroraLicenseReceiptVerifier.digest(hwid),
            "request_nonce": nonce, "plan": value["plan"] ?? "", "expires_at": value["expires_at"] ?? "",
            "session_expires_at": expiry, "iat": Int(Date().timeIntervalSince1970), "exp": Int(ceil(expires.timeIntervalSince1970)),
        ]
        let unsigned = [header as [String: Any], claims].map { AuroraLicenseReceiptVerifier.encodeBase64URL(try! JSONSerialization.data(withJSONObject: $0)) }.joined(separator: ".")
        value["request_protocol"] = 2
        value["license_receipt"] = unsigned + "." + AuroraLicenseReceiptVerifier.encodeBase64URL(try! key.signature(for: Data(unsigned.utf8)))
        envelope["data"] = value
        return try! JSONSerialization.data(withJSONObject: envelope)
    }
}

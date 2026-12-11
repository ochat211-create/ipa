import Foundation
import CryptoKit

struct AuroraLicenseReceiptVerifier {
    let keyID: String
    let publicKey: Data

    init(keyID: String = AuroraLicenseTrust.keyID,
         publicKey: Data = AuroraLicenseReceiptVerifier.decodeBase64URL(AuroraLicenseTrust.publicKeyBase64URL) ?? Data()) {
        self.keyID = keyID
        self.publicKey = publicKey
    }

    static func decodeBase64URL(_ value: String) -> Data? {
        guard !value.isEmpty, value.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95 }) else { return nil }
        let string = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard let data = Data(base64Encoded: string + String(repeating: "=", count: (4 - string.count % 4) % 4)), encodeBase64URL(data) == value else { return nil }
        return data
    }
    static func encodeBase64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    static func digest(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    func verify(_ value: AuroraLicenseData, token: String, hwid: String, nonce: String, now: Date = Date()) throws {
        struct Header: Decodable { let alg: String; let typ: String; let kid: String }
        struct Claims: Decodable {
            let iss: String; let aud: String; let request_protocol: Int
            let ipa_release_id: String; let ipa_version: String
            let session_sha256: String; let hwid_sha256: String; let request_nonce: String
            let plan: String; let expires_at: String; let session_expires_at: String
            let iat: Int; let exp: Int
        }
        guard value.requestProtocol == 2, let receipt = value.licenseReceipt, receipt.utf8.count <= 16384 else { throw AuroraClientError("INVALID_LICENSE_PROOF") }
        let parts = receipt.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, let headerBytes = Self.decodeBase64URL(parts[0]), headerBytes.count <= 1024,
              let payload = Self.decodeBase64URL(parts[1]), let signature = Self.decodeBase64URL(parts[2]), signature.count == 64,
              let header = try? JSONDecoder().decode(Header.self, from: headerBytes),
              header.alg == "EdDSA", header.typ == "JWT", header.kid == keyID,
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey),
              key.isValidSignature(signature, for: Data((parts[0] + "." + parts[1]).utf8)),
              let claims = try? JSONDecoder().decode(Claims.self, from: payload),
              claims.iss == "aurora-manager", claims.aud == "com.aurora.ios", claims.request_protocol == 2,
              claims.ipa_release_id == AuroraIPARelease.id, claims.ipa_version == AuroraIPARelease.version,
              claims.session_sha256 == Self.digest(token), claims.hwid_sha256 == Self.digest(hwid.trimmingCharacters(in: .whitespacesAndNewlines)),
              claims.request_nonce == nonce, claims.plan == value.plan,
              claims.expires_at == value.expiresAt, claims.session_expires_at == value.sessionExpiresAt,
              claims.iat <= Int(now.timeIntervalSince1970) + 120, claims.iat <= claims.exp,
              claims.exp > Int(now.timeIntervalSince1970),
              let expiry = AuroraLicenseSession.parseDate(value.sessionExpiresAt),
              Int(ceil(expiry.timeIntervalSince1970)) == claims.exp else {
            throw AuroraClientError("INVALID_LICENSE_PROOF")
        }
    }
}

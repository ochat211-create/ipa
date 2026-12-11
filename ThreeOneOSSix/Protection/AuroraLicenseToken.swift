// language: Swift, file: AuroraLicenseToken.swift, target: iOS 16+, arm64
// Short-lived signed grant. It is bound to the device key, the current build
// and a single-use nonce, and it carries an absolute expiry. The same Ed25519
// key that signs the licence receipt signs these tokens.
import Foundation
import CryptoKit

struct AuroraLicenseToken {
    struct Claims: Decodable {
        let iss: String
        let aud: String
        let sub: String          // device public key SHA-256
        let build: String        // AuroraProtectionCenter.buildDigest
        let nonce: String        // echoed single-use nonce
        let tier: String
        let iat: Int
        let exp: Int
    }

    let claims: Claims
    let receipt: String

    static func verify(_ jws: String, deviceKeyHash: String, build: String,
                       nonce: String, now: Date = Date()) throws {
        let parts = jws.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3,
              let header = decode(parts[0]), header.count <= 1024,
              let payload = decode(parts[1]),
              let signature = decode(parts[2]), signature.count == 64 else {
            throw AuroraClientError("INVALID_LICENSE_TOKEN")
        }
        guard let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: AuroraLicenseTrust.publicKey),
              publicKey.isValidSignature(signature, for: Data((parts[0] + "." + parts[1]).utf8)),
              let claims = try? JSONDecoder().decode(Claims.self, from: payload),
              claims.iss == "aurora-manager", claims.aud == "com.aurora.ios",
              claims.sub.caseInsensitiveCompare(deviceKeyHash) == .orderedSame,
              claims.build == build,
              claims.nonce == nonce,
              claims.iat <= Int(now.timeIntervalSince1970) + 120,
              claims.exp > Int(now.timeIntervalSince1970) else {
            throw AuroraClientError("INVALID_LICENSE_TOKEN")
        }
    }

    private static func decode(_ value: String) -> Data? {
        let padded = value.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        return Data(base64Encoded: padded + String(repeating: "=", count: (4 - padded.count % 4) % 4))
    }
}

/// Device key hash used as the `sub` claim. The server computes the same value
/// from the public key registered at activation.
func auroraDeviceKeyHash(_ publicKey: Data) -> String {
    SHA256.hash(data: publicKey).map { String(format: "%02x", $0) }.joined()
}

/// Single-use nonce source. 32 random bytes, lowercase hex.
func auroraNonce() -> String {
    var bytes = [UInt8](repeating: 0, count: 32)
    if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) != errSecSuccess {
        bytes = (0..<32).map { _ in UInt8.random(in: .min ... .max) }
    }
    return bytes.map { String(format: "%02x", $0) }.joined()
}

// language: Swift, file: AuroraSealedAsset.swift, target: iOS 16+, arm64
// Loader for files produced by scripts/seal_assets.py. The AES-GCM key is in
// Info.plist; the manifest binds the sealed bytes to a plaintext hash so a
// swapped blob with a valid seal is still rejected.
import Foundation
import CryptoKit

enum AuroraSealedAsset {
    struct Manifest: Decodable {
        struct Entry: Decodable {
            let path: String
            let plaintext_sha256: String
            let sealed: String
        }
        let entries: [Entry]
    }

    enum LoadError: Error {
        case noKey
        case missing
        case corrupt
        case hashMismatch
    }

    private static var key: SymmetricKey? {
        guard let encoded = Bundle.main.object(forInfoDictionaryKey: "AuroraAssetKey") as? String,
              let raw = Data(base64Encoded: encoded), raw.count == 32 else { return nil }
        return SymmetricKey(data: raw)
    }

    private static var manifest: Manifest? {
        guard let url = Bundle.main.resourceURL?.appendingPathComponent("sealed-manifest.json"),
              let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(Manifest.self, from: data)
    }

    /// Returns the plaintext for a repository-relative path, or nil when the
    /// file is not sealed into this build.
    static func load(_ path: String) throws -> Data? {
        guard let entry = manifest?.entries.first(where: { $0.path == path || $0.path.hasSuffix("/" + path) })
        else { return nil }
        guard let key else { throw LoadError.noKey }
        let base = (path as NSString).deletingLastPathComponent
        guard let url = Bundle.main.resourceURL?
            .appendingPathComponent(base)
            .appendingPathComponent(entry.sealed),
              let blob = try? Data(contentsOf: url, options: .mappedIfSafe),
              blob.count > 28, blob.prefix(7) == Data("AURSEAL1".utf8) else {
            throw LoadError.missing
        }
        let nonce = blob.subdata(in: 8..<20)
        let box = blob.subdata(in: 20..<blob.count)
        guard let box = try? AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                               ciphertext: box.dropLast(16),
                                               tag: box.suffix(16)),
              let plaintext = try? AES.GCM.open(box, using: key,
                                                authenticating: Data((entry.path as NSString).lastPathComponent.utf8)) else {
            throw LoadError.corrupt
        }
        let digest = SHA256.hash(data: plaintext).map { String(format: "%02x", $0) }.joined()
        guard digest.caseInsensitiveCompare(entry.plaintext_sha256) == .orderedSame else {
            throw LoadError.hashMismatch
        }
        return plaintext
    }
}

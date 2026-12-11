import Foundation
import CryptoKit
import MachO

/// Reads immutable data linked into this process's main Mach-O executable.
/// Public dyld/getsectiondata APIs; no extraction to the application bundle.
enum AuroraEmbeddedResources {
    private static let contents: Result<[String: Data], Error> = Result {
        guard let header = _dyld_get_image_header(0), header.pointee.magic == MH_MAGIC_64 else {
            throw failure("The embedded asset image is unavailable.")
        }
        var length: UInt = 0
        let pointer = UnsafeRawPointer(header).assumingMemoryBound(to: mach_header_64.self)
        guard let bytes = getsectiondata(pointer, "__TEXT", "__aurora_assets", &length),
              length > 0, length <= 4 * 1024 * 1024 else {
            throw failure("The embedded asset section is missing or invalid.")
        }
        return try decode(Data(bytes: bytes, count: Int(length)))
    }

    static func data(for name: String) throws -> Data {
        guard let data = try contents.get()[name] else { throw failure("An embedded asset is missing: " + name) }
        return data
    }

    /// Number of assets that passed the signed-manifest check. Reading the
    /// count runs the full verification once; the protection layer reports it.
    static func verifiedCount() throws -> Int { try contents.get().count }

    static func decode(_ data: Data) throws -> [String: Data] {
        guard !data.isEmpty, data.count <= 4 * 1024 * 1024,
              let archive = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              archive["version"] as? Int == 1,
              let files = archive["files"] as? [String: Data],
              let hashes = archive["sha256"] as? [String: String],
              let manifest = archive["signed_manifest"] as? [String: String],
              manifest["key_id"] == AuroraLicenseTrust.keyID,
              let payload = manifest["payload"], let signatureString = manifest["signature"],
              let signature = Data(base64Encoded: signatureString), signature.count == 64,
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: AuroraLicenseTrust.publicKey),
              key.isValidSignature(signature, for: Data(("AURORA-ASSETS-V1\n" + payload).utf8)),
              !files.isEmpty, files.count <= 32, Set(files.keys) == Set(hashes.keys) else {
            throw failure("The embedded asset archive is invalid.")
        }
        struct Manifest: Decodable { let version: Int; let files: [String: String] }
        guard let signed = try? JSONDecoder().decode(Manifest.self, from: Data(payload.utf8)), signed.version == 1 else {
            throw failure("The signed asset manifest is invalid.")
        }
        for (name, value) in files {
            let digest = SHA256.hash(data: value).map { String(format: "%02x", $0) }.joined()
            guard !value.isEmpty, hashes[name] == digest, signed.files[name] == digest else { throw failure("An embedded asset failed verification: " + name) }
        }
        return files
    }

    private static func failure(_ message: String) -> NSError {
        NSError(domain: "AURORA.Resources", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }

    static let noticeNames = ["NOTICE.md", "LICENSE", "sing-box-LICENSE.txt", "Go-LICENSE.txt"]
    static func notice(_ name: String) throws -> String {
        guard noticeNames.contains(name), let text = String(data: try data(for: "legal/" + name), encoding: .utf8) else {
            throw failure("The requested notice is unavailable.")
        }
        return text
    }
}

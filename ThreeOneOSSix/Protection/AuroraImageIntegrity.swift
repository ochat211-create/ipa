// language: Swift, file: AuroraImageIntegrity.swift, target: iOS 16+, arm64
// Compares every bundle framework/dylib that is actually loaded with a manifest
// written at packaging time. A substituted binary is caught even when the main
// executable is untouched. Missing manifest fails open; only a listed image that
// differs, or a loaded bundle image absent from the manifest, is a signal.
import Foundation
import CryptoKit

enum AuroraImageIntegrity {
    struct Manifest: Decodable {
        struct Entry: Decodable {
            let path: String   // path relative to the bundle
            let sha256: String
        }
        let images: [Entry]
    }

    private(set) static var mismatchCount = 0

    private static var manifest: [String: String] {
        guard let url = Bundle.main.resourceURL?.appendingPathComponent("image-manifest.json"),
              let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode(Manifest.self, from: data) else { return [:] }
        return Dictionary(decoded.images.map { ($0.path, $0.sha256.lowercased()) },
                          uniquingKeysWith: { first, _ in first })
    }

    /// Empty manifest means the build was not hardened; do nothing.
    @discardableResult
    static func verify() -> Int {
        let expected = manifest
        guard !expected.isEmpty else { mismatchCount = 0; return 0 }
        let root = Bundle.main.bundlePath
        var mismatches = 0

        for (relative, digest) in expected {
            let url = URL(fileURLWithPath: root).appendingPathComponent(relative)
            guard let bytes = try? Data(contentsOf: url, options: .mappedIfSafe) else {
                mismatches += 1
                continue
            }
            let actual = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
            if actual != digest { mismatches += 1 }
        }

        // A loaded bundle image the manifest never listed is also a change.
        for image in aurora_protection_bundle_images() {
            guard let path = image["path"], path.hasPrefix(root) else { continue }
            let relative = String(path.dropFirst(root.count).drop(while: { $0 == "/" }))
            if expected[relative] == nil { mismatches += 1 }
        }

        mismatchCount = mismatches
        if mismatches > 0 { log("protection: \\(mismatches) bundle image mismatch(es)") }
        return mismatches
    }

    static var isIntact: Bool { mismatchCount == 0 }
}

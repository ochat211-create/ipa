import Foundation
import CryptoKit

struct AuroraVPNConfiguration {
    struct Manifest: Decodable {
        let name: String
        let sourceSHA256: String
        let configurationSHA256: String
        enum CodingKeys: String, CodingKey {
            case name
            case sourceSHA256 = "source_sha256"
            case configurationSHA256 = "configuration_sha256"
        }
    }
    let name: String
    let text: String
    let digest: String

    static func load() throws -> AuroraVPNConfiguration {
        try load(manifest: AuroraEmbeddedResources.data(for: "vpn/manifest.json"),
                 source: AuroraEmbeddedResources.data(for: "vpn/profile.bpf"),
                 config: AuroraEmbeddedResources.data(for: "vpn/config.json"))
    }

    static func load(manifest: Data, source: Data, config: Data) throws -> AuroraVPNConfiguration {
        let value = try JSONDecoder().decode(Manifest.self, from: manifest)
        func sha(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
        guard sha(source) == value.sourceSHA256, sha(config) == value.configurationSHA256,
              source.starts(with: [3, 1]), let text = String(data: config, encoding: .utf8),
              let object = try JSONSerialization.jsonObject(with: config) as? [String: Any],
              let inbounds = object["inbounds"] as? [[String: Any]],
              inbounds.contains(where: { $0["type"] as? String == "tun" }) else {
            throw failure("The built-in VPN profile failed its integrity check.")
        }
        return AuroraVPNConfiguration(name: value.name, text: text, digest: value.configurationSHA256)
    }

    static func failure(_ message: String) -> NSError {
        NSError(domain: "AURORA.VPN", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }

    static func failure(_ stage: String, underlying: Error) -> NSError {
        NSError(domain: "AURORA.VPN", code: 1, userInfo: [
            NSLocalizedDescriptionKey: stage + ": " + describe(underlying),
            NSUnderlyingErrorKey: underlying as NSError
        ])
    }

    static func describe(_ error: Error) -> String {
        let value = error as NSError
        return value.localizedDescription + " [" + value.domain + ":" + String(value.code) + "]"
    }
}

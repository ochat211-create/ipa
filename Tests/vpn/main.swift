import Foundation
import CryptoKit

@main
struct VPNConfigurationTests {
    static func main() throws {
        let root = URL(fileURLWithPath: CommandLine.arguments[1]).appendingPathComponent("VPN")
        let manifest = try Data(contentsOf: root.appendingPathComponent("manifest.json"))
        let source = try Data(contentsOf: root.appendingPathComponent("Tubebong.bpf"))
        let config = try Data(contentsOf: root.appendingPathComponent("config.json"))
        let value = try AuroraVPNConfiguration.load(manifest: manifest, source: source, config: config)
        precondition(value.name == "AURORA BYPASS")
        func reject(_ input: Data, _ profile: Data) {
            do {
                _ = try AuroraVPNConfiguration.load(manifest: manifest, source: profile, config: input)
                fatalError("Corrupted profile accepted")
            } catch { }
        }
        reject(config + Data([32]), source)
        reject(config, source + Data([0]))
        reject(Data("{}".utf8), source)
        let linked = try AuroraVPNConfiguration.load()
        precondition(linked.name == "AURORA BYPASS" && linked.digest == value.digest)
        let assembly = try AuroraEmbeddedResources.data(for: "patch/Assembly-CSharp-patch.bytes")
        let expected = try Data(contentsOf: root.deletingLastPathComponent().appendingPathComponent("file/Assembly-CSharp-patch.bytes"))
        precondition(assembly == expected)
        let archiveURL = root.deletingLastPathComponent().appendingPathComponent("Vendor/AuroraHostAssets.bin")
        let bytes = try Data(contentsOf: archiveURL)
        var altered = try PropertyListSerialization.propertyList(from: bytes, format: nil) as! [String: Any]
        var entries = altered["files"] as! [String: Data]
        entries["vpn/config.json"] = Data("{}".utf8)
        altered["files"] = entries
        let corrupt = try PropertyListSerialization.data(fromPropertyList: altered, format: .binary, options: 0)
        do { _ = try AuroraEmbeddedResources.decode(corrupt); fatalError("Modified archive accepted") } catch { }
        var hashes = altered["sha256"] as! [String: String]
        hashes["vpn/config.json"] = SHA256.hash(data: Data("{}".utf8)).map { String(format: "%02x", $0) }.joined()
        altered["sha256"] = hashes
        let rehashed = try PropertyListSerialization.data(fromPropertyList: altered, format: .binary, options: 0)
        do { _ = try AuroraEmbeddedResources.decode(rehashed); fatalError("Rehashed modified archive accepted") } catch { }
        var signed = altered["signed_manifest"] as! [String: String]
        var payload = try JSONSerialization.jsonObject(with: Data(signed["payload"]!.utf8)) as! [String: Any]
        var signedHashes = payload["files"] as! [String: String]
        signedHashes["vpn/config.json"] = hashes["vpn/config.json"]
        payload["files"] = signedHashes
        signed["payload"] = String(data: try JSONSerialization.data(withJSONObject: payload), encoding: .utf8)
        altered["signed_manifest"] = signed
        let forged = try PropertyListSerialization.data(fromPropertyList: altered, format: .binary, options: 0)
        do { _ = try AuroraEmbeddedResources.decode(forged); fatalError("Forged signed manifest accepted") } catch { }
        let license = try AuroraEmbeddedResources.notice("LICENSE")
        precondition(license.contains("GNU GENERAL PUBLIC LICENSE"))
        print("PASS: native Mach-O asset loading, original payload bytes, notices and corrupted asset rejection")
    }
}

import Foundation

/// Public verification key only. Private signing material stays on AuroraManager.
enum AuroraLicenseTrust {
    static let keyID = "fa57f8dfe23aa801"
    static let publicKeyBase64URL = "T6aetm5uawdobm5Tg__WsEDJ6QDQC32S6w285Dtd2S4"
    static var publicKey: Data {
        let value = publicKeyBase64URL.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        return Data(base64Encoded: value + String(repeating: "=", count: (4 - value.count % 4) % 4)) ?? Data()
    }
}

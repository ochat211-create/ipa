import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

struct AuroraAnnouncement: Decodable, Identifiable, Equatable {
    let id: String
    let title: String
    let content: String
    let severity: String
}

struct AuroraRemoteStatus: Decodable {
    struct Release: Decodable {
        let id: String
        let version: String
        let enabled: Bool
        let updateURL: String?
        enum CodingKeys: String, CodingKey { case id, version, enabled; case updateURL = "update_url" }
    }
    struct Access: Decodable {
        let allowed: Bool
        let code: String
        let message: String
    }
    struct Maintenance: Decodable {
        let enabled: Bool
        let message: String
    }
    let release: Release?
    let access: Access
    let maintenance: Maintenance
    let announcements: [AuroraAnnouncement]

    func validate() throws {
        if let release, release.id != AuroraIPARelease.id || release.version != AuroraIPARelease.version {
            throw AuroraClientError("INVALID_RESPONSE")
        }
        let expected = release?.enabled == true && !maintenance.enabled
        let code = release?.enabled != true ? "UPDATE_REQUIRED" : maintenance.enabled ? "MAINTENANCE" : "OPERATIONAL"
        guard access.allowed == expected, access.code == code else { throw AuroraClientError("INVALID_RESPONSE") }
    }

    var updateURL: URL? {
        guard let raw = release?.updateURL, let url = URL(string: raw),
              url.scheme?.lowercased() == "https", url.host != nil,
              url.user == nil, url.password == nil else { return nil }
        return url
    }
}

struct AuroraRemotePolicyClient {
    let endpoint: URL
    let transport: URLSession

    /// Sealed in the app target; the literal branch is for the standalone Swift
    /// test build, which has no bridging header.
    static var defaultEndpoint: URL {
        #if AURORA_GUARD
        let raw = String(cString: zg_sealed(UInt32(ZGSealedStatusURL.rawValue)))
        #else
        let raw = "https://43-156-44-219.sslip.io/api/v1/ipa/status"
        #endif
        return URL(string: raw) ?? URL(string: "https://invalid.local/api/v1/ipa/status")!
    }

    init(endpoint: URL = AuroraRemotePolicyClient.defaultEndpoint, transport: URLSession? = nil) {
        self.endpoint = endpoint
        self.transport = transport ?? URLSession(configuration: .ephemeral, delegate: AuroraRedirectPolicy(), delegateQueue: nil)
    }
    func status() async throws -> AuroraRemoteStatus {
        guard endpoint.scheme == "https", var components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false) else { throw AuroraClientError("HTTPS_REQUIRED") }
        components.queryItems = [URLQueryItem(name: "release_id", value: AuroraIPARelease.id)]
        guard let url = components.url else { throw AuroraClientError("INVALID_RESPONSE") }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 20)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, response): (Data, URLResponse)
        do { (data, response) = try await transport.data(for: request) }
        catch is CancellationError { throw CancellationError() }
        catch { throw AuroraClientError("NETWORK_ERROR") }
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else { throw AuroraClientError("NETWORK_ERROR") }
        struct Envelope: Decodable { let success: Bool; let data: AuroraRemoteStatus? }
        guard let envelope = try? JSONDecoder().decode(Envelope.self, from: data), envelope.success, let status = envelope.data else { throw AuroraClientError("INVALID_RESPONSE") }
        try status.validate()
        return status
    }
}

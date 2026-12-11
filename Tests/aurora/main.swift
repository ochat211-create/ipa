import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

private var assertions = 0
private func expect(_ condition: @autoclosure () -> Bool, _ label: String) {
    guard condition() else { fatalError("FAIL: " + label) }
    assertions += 1
}

private final class LicenseFixture: URLProtocol {
    static var response: (Int, Data) = (200, Data())
    static var lastRequest: URLRequest?
    static var lastBody = Data()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lastRequest = request
        Self.lastBody = LicenseProofFixture.body(request)
        let (status, raw) = request.url?.lastPathComponent == "challenge" ? (200, LicenseProofFixture.challenge()) : Self.response
        let data = LicenseProofFixture.signed(raw, request: request, body: Self.lastBody)
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

@main
private struct AuroraTests {
    static func envelope(_ code: String = "LICENSE_VALID", token: Bool = true,
                         expiry: String = "2099-01-02T00:00:00.000Z",
                         sessionExpiry: String = "2099-01-01T00:30:00.000Z",
                         success: Bool = true) -> Data {
        var data: [String: Any] = ["ipa_release_id": AuroraIPARelease.id, "ipa_version": AuroraIPARelease.version, "status": "active", "plan": "7day", "expires_at": expiry,
                                   "remaining_seconds": 86400, "session_expires_at": sessionExpiry]
        if token { data["session_token"] = "synthetic-fixture-token" }
        return try! JSONSerialization.data(withJSONObject: ["success": success, "code": code, "data": data])
    }

    static func rejected(_ bytes: Data, previousToken: String? = nil, code: String) {
        do {
            let value = try JSONDecoder().decode(AuroraLicenseEnvelope.self, from: bytes)
            _ = try AuroraLicenseSession.parse(value, previousToken: previousToken)
            fatalError("Unexpected accepted response")
        } catch let error as AuroraClientError { expect(error.code == code, "reject " + code) }
        catch { fatalError("Unexpected error: \(error)") }
    }

    static func expectClientError(_ code: String, operation: () async throws -> Void) async {
        do { try await operation(); fatalError("Unexpected client acceptance") }
        catch let error as AuroraClientError { expect(error.code == code, "client rejects " + code) }
        catch { fatalError("Unexpected client error: \(error)") }
    }

    static func remotePolicyTests(_ transport: URLSession) async throws {
        let endpoint = URL(string: "https://aurora-fixture.invalid/api/v1/ipa/status")!
        let client = AuroraRemotePolicyClient(endpoint: endpoint, transport: transport)
        func fixture(enabled: Bool = true, maintenance: Bool = false, id: String = AuroraIPARelease.id,
                     version: String = AuroraIPARelease.version, url: String = "https://example.invalid/update") throws -> Data {
            try JSONSerialization.data(withJSONObject: ["success": true, "data": [
                "release": ["id": id, "version": version, "enabled": enabled, "update_url": url],
                "access": ["allowed": enabled && !maintenance, "code": !enabled ? "UPDATE_REQUIRED" : maintenance ? "MAINTENANCE" : "OPERATIONAL", "message": "fixture"],
                "maintenance": ["enabled": maintenance, "message": "Synthetic maintenance"],
                "announcements": [["id": "synthetic-announcement", "title": "Fixture", "content": "Plain text", "severity": "info"]]
            ]])
        }
        LicenseFixture.response = (200, try fixture())
        let allowed = try await client.status()
        expect(allowed.access.allowed && allowed.announcements.count == 1, "shared announcements")
        expect(URLComponents(url: LicenseFixture.lastRequest!.url!, resolvingAgainstBaseURL: false)?.queryItems?.first?.value == AuroraIPARelease.id, "compiled policy identity")
        LicenseFixture.response = (200, try fixture(enabled: false))
        let disabled = try await client.status()
        expect(!disabled.access.allowed && disabled.access.code == "UPDATE_REQUIRED", "disabled release needs update")
        expect(disabled.updateURL?.scheme == "https", "configured update link")
        LicenseFixture.response = (200, try fixture(maintenance: true))
        let maintenance = try await client.status()
        expect(!maintenance.access.allowed && maintenance.maintenance.enabled, "shared maintenance blocks use")
        for (id, version) in [(UUID().uuidString, "1.1"), (AuroraIPARelease.id, "1.2")] {
            LicenseFixture.response = (200, try fixture(id: id, version: version))
            await expectClientError("INVALID_RESPONSE") { _ = try await client.status() }
        }
        LicenseFixture.response = (200, try fixture(url: "http://example.invalid/update"))
        let insecure = try await client.status()
        expect(insecure.updateURL == nil, "never open an insecure update link")
        LicenseFixture.response = (503, Data())
        await expectClientError("NETWORK_ERROR") { _ = try await client.status() }
        var missingReceipt = try JSONSerialization.jsonObject(with: envelope()) as! [String: Any]
        var licenseData = missingReceipt["data"] as! [String: Any]
        licenseData.removeValue(forKey: "ipa_release_id")
        licenseData.removeValue(forKey: "ipa_version")
        missingReceipt["data"] = licenseData
        rejected(try JSONSerialization.data(withJSONObject: missingReceipt), code: "INVALID_RESPONSE")
        LicenseFixture.response = (503, try JSONSerialization.data(withJSONObject: ["success": false, "code": "MAINTENANCE", "data": ["expires_at": "2099-01-01T00:00:00Z"]]))
        await expectClientError("MAINTENANCE") { _ = try await AuroraLicenseClient(transport: transport, receiptVerifier: LicenseProofFixture.verifier).authenticate(key: "ABCDEFGHIJKLMNOPQ", hwid: "fixture") }
    }

    static func fileTests() throws {
        enum TestFailure: Error { case secondWrite }
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("Aurora-Fixture-" + UUID().uuidString)
        let folder = root.appendingPathComponent("Documents", isDirectory: true)
        let backup = root.appendingPathComponent("PrivateBackups", isDirectory: true)
        try fm.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }
        let names = AuroraFileTransaction.filenames
        let originals = [names[0]: Data("original assembly fixture".utf8), names[1]: Data("original config fixture".utf8)]
        let payloads = [names[0]: Data("replacement assembly fixture".utf8), names[1]: Data("replacement config fixture".utf8)]
        func seed() throws {
            for name in names { try originals[name]!.write(to: folder.appendingPathComponent(name)) }
            try fm.setAttributes([.posixPermissions: 0o640], ofItemAtPath: folder.appendingPathComponent(names[1]).path)
        }
        func read(_ name: String) throws -> Data { try Data(contentsOf: folder.appendingPathComponent(name)) }
        func install(_ hook: ((Int) throws -> Void)? = nil) throws {
            try AuroraFileTransaction.install(game: .global, payloads: payloads, folder: folder, backupRoot: backup, beforeWrite: hook)
        }
        func restore(_ target: URL? = nil) throws {
            try AuroraFileTransaction.restore(game: .global, folder: target ?? folder, backupRoot: backup)
        }
        try seed()
        try install()
        let firstID = AuroraFileTransaction.latest(game: .global, backupRoot: backup)!.0.id
        for name in names { let bytes = try read(name); expect(bytes == payloads[name], "verified file installation") }
        let mode = try fm.attributesOfItem(atPath: folder.appendingPathComponent(names[1]).path)[.posixPermissions] as! NSNumber
        expect(mode.intValue == 0o640, "preserve per-file permissions")
        try install()
        expect(AuroraFileTransaction.latest(game: .global, backupRoot: backup)!.0.id == firstID, "reinstallation preserves original backup")
        try restore()
        for name in names { let bytes = try read(name); expect(bytes == originals[name], "original bytes restored") }
        expect(AuroraFileTransaction.latest(game: .global, backupRoot: backup) == nil, "restored journal is closed")

        try fm.removeItem(at: folder.appendingPathComponent(names[1]))
        try install()
        try restore()
        expect(!fm.fileExists(atPath: folder.appendingPathComponent(names[1]).path), "restore removes a file originally absent")
        try seed()
        do { try install { if $0 == 1 { throw TestFailure.secondWrite } }; fatalError("Expected second-file failure") }
        catch TestFailure.secondWrite { assertions += 1 }
        for name in names { let bytes = try read(name); expect(bytes == originals[name], "rollback restores both files") }
        expect(AuroraFileTransaction.latest(game: .global, backupRoot: backup) == nil, "rolled-back transaction not accepted as applied")

        let outside = root.appendingPathComponent("unrelated.txt")
        try Data("unrelated".utf8).write(to: outside)
        try fm.removeItem(at: folder.appendingPathComponent(names[1]))
        try fm.createSymbolicLink(at: folder.appendingPathComponent(names[1]), withDestinationURL: outside)
        do { try install(); fatalError("Accepted symlink") }
        catch let error as AuroraClientError { expect(error.code == "UNSAFE_FILE", "reject symlink target") }
        let outsideData = try Data(contentsOf: outside)
        expect(outsideData == Data("unrelated".utf8), "unrelated file not changed")
        try fm.removeItem(at: folder.appendingPathComponent(names[1]))
        try seed()
        var extra = payloads
        extra["../unrelated.txt"] = Data("bad".utf8)
        do { try AuroraFileTransaction.install(game: .global, payloads: extra, folder: folder, backupRoot: backup); fatalError("Accepted arbitrary filename") }
        catch let error as AuroraClientError { expect(error.code == "FILES_INVALID", "only two allowlisted basenames") }

        try install()
        let other = root.appendingPathComponent("OtherDocuments", isDirectory: true)
        try fm.createDirectory(at: other, withIntermediateDirectories: true)
        do { try restore(other); fatalError("Accepted wrong restore folder") }
        catch let error as AuroraClientError { expect(error.code == "FOLDER_MISMATCH", "bind recovery to selected directory") }
        try Data("game changed config".utf8).write(to: folder.appendingPathComponent(names[1]))
        do { try restore(); fatalError("Overwrote changed target") }
        catch let error as AuroraClientError { expect(error.code == "TARGET_CHANGED", "refuse changed target") }
        let changed = try read(names[1])
        expect(changed == Data("game changed config".utf8), "changed target retained")
        try payloads[names[1]]!.write(to: folder.appendingPathComponent(names[1]))
        try restore()

        try install()
        let active = AuroraFileTransaction.latest(game: .global, backupRoot: backup)!
        try Data("tampered".utf8).write(to: active.1.appendingPathComponent(names[0]))
        do { try restore(); fatalError("Restored corrupt backup") }
        catch let error as AuroraClientError { expect(error.code == "BACKUP_INVALID", "verify backup integrity") }
        let stillPatched = try read(names[0])
        expect(stillPatched == payloads[names[0]], "corrupt backup does not overwrite target")
        try originals[names[0]]!.write(to: active.1.appendingPathComponent(names[0]))
        var interrupted = active.0
        interrupted.state = .prepared
        try JSONEncoder().encode(interrupted).write(to: active.1.appendingPathComponent("journal.json"))
        try originals[names[0]]!.write(to: folder.appendingPathComponent(names[0]))
        try restore()
        for name in names { let bytes = try read(name); expect(bytes == originals[name], "interrupted transaction recovery") }
        print("PASS: ordinary-directory install, permissions, rollback, recovery and tamper fixtures")
    }

    static func main() async throws {
        try await receiptTests()
        try await injectionConnectionTests()
        let normalized = try AuroraLicensePolicy.normalizedKey(" abcdefghijklmnopq \n")
        expect(normalized == "ABCDEFGHIJKLMNOPQ", "normalize key")
        for value in ["", "SHORT", "ABCDEFGHIJKLMNOP!", String(repeating: "Ａ", count: 17), String(repeating: "A", count: 18)] {
            do { _ = try AuroraLicensePolicy.normalizedKey(value); fatalError("Accepted invalid key") }
            catch let error as AuroraClientError { expect(error.code == "INVALID_KEY_FORMAT", "format rejection") }
        }
        let decoded = try JSONDecoder().decode(AuroraLicenseEnvelope.self, from: envelope())
        let session = try AuroraLicenseSession.parse(decoded)
        expect(session.token == "synthetic-fixture-token", "accept a complete fixture")
        let heartbeat = try JSONDecoder().decode(AuroraLicenseEnvelope.self, from: envelope(token: false))
        let renewed = try AuroraLicenseSession.parse(heartbeat, previousToken: session.token)
        expect(renewed.token == session.token, "heartbeat preserves token")
        rejected(envelope(token: false), code: "INVALID_RESPONSE")
        rejected(envelope(expiry: "2000-01-01T00:00:00Z"), code: "INVALID_RESPONSE")
        rejected(envelope(sessionExpiry: "2000-01-01T00:00:00Z"), code: "INVALID_RESPONSE")
        rejected(envelope(sessionExpiry: "2099-01-03T00:00:00Z"), code: "INVALID_RESPONSE")
        rejected(envelope("KEY_BANNED", success: false), code: "KEY_BANNED")
        rejected(envelope("LICENSE_VALID", success: false), code: "LICENSE_VALID")
        expect(AuroraGame.allCases.count == 3, "only three games")
        expect(AuroraGame.allCases.map(\.bundleID) == ["com.dts.freefireth", "com.garena.game.ffi", "com.garena.ffvn"], "exact bundle identifiers")
        expect(Set(AuroraGame.allCases.map(\.projectID)).count == 3, "distinct backup identities")

        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [LicenseFixture.self]
        let transport = URLSession(configuration: config)
        defer { transport.invalidateAndCancel() }
        let client = AuroraLicenseClient(baseURL: URL(string: "https://aurora-fixture.invalid/api/v1/ipa/license")!, transport: transport, receiptVerifier: LicenseProofFixture.verifier)
        LicenseFixture.response = (200, envelope())
        _ = try await client.authenticate(key: "ABCDEFGHIJKLMNOPQ", hwid: "synthetic-installation")
        expect(LicenseFixture.lastRequest?.url?.path == "/api/v1/ipa/license/activate", "activation route")
        expect(LicenseFixture.lastRequest?.httpMethod == "POST", "activation method")
        let activationBody = try JSONSerialization.jsonObject(with: LicenseFixture.lastBody) as! [String: String]
        expect(Set(activationBody.keys) == ["key", "hwid", "version", "platform", "release_id", "request_nonce"], "exact activation contract")
        expect(activationBody["hwid"] == "synthetic-installation", "installation binding")
        expect(activationBody["platform"] == "ios", "platform contract")
        expect(activationBody["release_id"] == AuroraIPARelease.id && activationBody["version"] == "1.1", "compiled identity does not use Info.plist")
        _ = try await client.authenticate(key: "ABCDEFGHIJKLMNOPQ", hwid: "synthetic-installation", validateOnly: true)
        expect(LicenseFixture.lastRequest?.url?.path == "/api/v1/ipa/license/validate", "renewal route")
        LicenseFixture.response = (200, envelope(token: false))
        _ = try await client.heartbeat(session: session, hwid: "synthetic-installation")
        expect(LicenseFixture.lastRequest?.value(forHTTPHeaderField: "Authorization") == "Bearer synthetic-fixture-token", "heartbeat authorization")
        for (status, code) in [(403,"KEY_EXPIRED"),(403,"HWID_MISMATCH"),(503,"MAINTENANCE"),(401,"SESSION_EXPIRED")] {
            LicenseFixture.response = (status, try JSONSerialization.data(withJSONObject: ["success": false,"code":code]))
            await expectClientError(code) { _ = try await client.heartbeat(session: session, hwid: "synthetic-installation") }
        }
        LicenseFixture.response = (200, Data("not-json".utf8))
        await expectClientError("INVALID_RESPONSE") { _ = try await client.authenticate(key: "ABCDEFGHIJKLMNOPQ", hwid: "synthetic-installation") }
        LicenseFixture.response = (403, envelope())
        await expectClientError("LICENSE_VALID") { _ = try await client.authenticate(key: "ABCDEFGHIJKLMNOPQ", hwid: "synthetic-installation") }
        LicenseFixture.response = (200, try JSONSerialization.data(withJSONObject: ["success": true,"code":"LOGGED_OUT"]))
        try await client.logout(token: "synthetic-fixture-token")
        expect(LicenseFixture.lastRequest?.url?.path.hasSuffix("/logout") == true, "logout route")
        let insecure = AuroraLicenseClient(baseURL: URL(string: "http://aurora-fixture.invalid")!, transport: transport, receiptVerifier: LicenseProofFixture.verifier)
        await expectClientError("HTTPS_REQUIRED") { _ = try await insecure.authenticate(key: "ABCDEFGHIJKLMNOPQ", hwid: "synthetic-installation") }
        try await remotePolicyTests(transport)
        try fileTests()
        print("PASS: \(assertions) AURORA license, target and ordinary-directory assertions (synthetic fixtures only)")
    }

    static func receiptTests() async throws {
        var request = URLRequest(url: URL(string: "https://fixture.invalid/activate")!)
        let body = try JSONSerialization.data(withJSONObject: ["hwid": "synthetic-installation", "request_nonce": LicenseProofFixture.nonce])
        request.httpBody = body
        let signed = LicenseProofFixture.signed(envelope(), request: request, body: body)
        let signedEnvelope = try JSONDecoder().decode(AuroraLicenseEnvelope.self, from: signed)
        let value = signedEnvelope.data!
        let verifier = LicenseProofFixture.verifier
        try verifier.verify(value, token: "synthetic-fixture-token", hwid: "synthetic-installation", nonce: LicenseProofFixture.nonce)
        for (token, hwid, nonce) in [("wrong-token", "synthetic-installation", LicenseProofFixture.nonce), ("synthetic-fixture-token", "wrong-device", LicenseProofFixture.nonce), ("synthetic-fixture-token", "synthetic-installation", String(repeating: "b", count: 64))] {
            await expectClientError("INVALID_LICENSE_PROOF") { try verifier.verify(value, token: token, hwid: hwid, nonce: nonce) }
        }
        var object = try JSONSerialization.jsonObject(with: signed) as! [String: Any]
        var data = object["data"] as! [String: Any]
        data["plan"] = "forged-plan"
        object["data"] = data
        let modified = try JSONDecoder().decode(AuroraLicenseEnvelope.self, from: JSONSerialization.data(withJSONObject: object)).data!
        await expectClientError("INVALID_LICENSE_PROOF") { try verifier.verify(modified, token: "synthetic-fixture-token", hwid: "synthetic-installation", nonce: LicenseProofFixture.nonce) }
        let wrong = AuroraLicenseReceiptVerifier(keyID: LicenseProofFixture.keyID, publicKey: Data(repeating: 0, count: 32))
        await expectClientError("INVALID_LICENSE_PROOF") { try wrong.verify(value, token: "synthetic-fixture-token", hwid: "synthetic-installation", nonce: LicenseProofFixture.nonce) }
        await expectClientError("INVALID_LICENSE_PROOF") { try verifier.verify(value, token: "synthetic-fixture-token", hwid: "synthetic-installation", nonce: LicenseProofFixture.nonce, now: Date(timeIntervalSince1970: 4_200_000_000)) }
        print("PASS: Ed25519 license receipts reject changed tokens, devices, nonces, claims, untrusted keys and expired proof")
    }

    @MainActor
    static func injectionConnectionTests() async throws {
        var connected = false
        var validations = 0
        var operations = 0
        func attempt(_ validation: () async throws -> Void) async throws {
            try await AuroraInjectionGate.authorize(isConnected: { connected }, authorizeSession: validation)
            operations += 1
        }
        await expectClientError("VPN_REQUIRED") {
            try await attempt { validations += 1 }
        }
        expect(validations == 0 && operations == 0, "disconnected start performs no authorization or protected operation")
        connected = true
        try await attempt { validations += 1 }
        expect(validations == 1 && operations == 1, "connected and authorized request reaches the operation once")
        await expectClientError("VPN_REQUIRED") {
            try await attempt {
                validations += 1
                await Task.yield()
                connected = false
            }
        }
        expect(validations == 2 && operations == 1, "connection loss during asynchronous authorization blocks the operation")
        connected = true
        await expectClientError("KEY_BANNED") {
            try await attempt { throw AuroraClientError("KEY_BANNED") }
        }
        expect(operations == 1, "connection alone never bypasses license rejection")
        print("PASS: Inject connection gate rejects disconnected requests, connection loss during validation and rejected licenses without executing protected work")
    }
}

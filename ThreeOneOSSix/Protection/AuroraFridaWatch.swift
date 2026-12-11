// language: Swift, file: AuroraFridaWatch.swift, target: iOS 16+, arm64
// Frida-specific detection and the .vlizer evidence file.
//
// Detection has four independent legs; any one is enough to write evidence:
// loaded image names, the default frida-server port on loopback, the FRIDA
// environment variables, and a DYLD_INSERT_LIBRARIES value naming frida.
//
// The evidence file is written to Documents/VLIZER/<timestamp>.vlizer so it is
// visible in Files.app (UIFileSharingEnabled is on). Twenty newest are kept.
import Foundation

enum AuroraFridaWatch {
    struct Report: Codable {
        let timestamp: String
        let frida: Bool
        let proxy: Bool
        let mitmMismatch: Bool
        let images: [String]
        let openPorts: [Int]
        let environment: [String: String]
        let watermark: String
        let build: String
        let os: String
        let verdict: String
    }

    private static var wroteThisLaunch = false

    // MARK: - Probe

    private static func openLoopbackPort(_ port: UInt16) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPointer in
                connect(fd, sockaddrPointer, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return result == 0
    }

    private static func fridaImages() -> [String] {
        aurora_protection_injected_images().filter {
            $0.localizedCaseInsensitiveContains("frida")
                || $0.localizedCaseInsensitiveContains("gadget")
        }
    }

    private static func fridaEnvironment() -> [String: String] {
        var found: [String: String] = [:]
        for key in ["FRIDA", "FRIDA_SERVER", "DYLD_INSERT_LIBRARIES"] {
            guard let value = key.withCString({ getenv($0) }), value.pointee != 0,
                  let text = String(validatingUTF8: value),
                  text.localizedCaseInsensitiveContains("frida") else { continue }
            found[key] = text
        }
        return found
    }

    /// Full probe. Writes the evidence file when any leg trips, at most once
    /// per launch so a foreground cycle does not spam the folder.
    ///
    /// The C guard core runs the same four legs plus three the Swift layer cannot
    /// do cheaply (thread names, an inline-hook check on its own prologues, and a
    /// dlsym probe). Its verdict is ORed in here rather than replacing these
    /// probes: this file is the readable, testable copy, and the C layer is the
    /// one that survives a swizzle of this enum.
    @discardableResult
    static func evaluate() -> Bool {
        let images = fridaImages()
        let ports: [Int] = [27042, 27043].filter { openLoopbackPort(UInt16($0)) }
        let environment = fridaEnvironment()
        let core = zg_guard_frida_seen()
        let frida = core || !images.isEmpty || !ports.isEmpty || !environment.isEmpty

        let proxy = AuroraNetworkGuard.proxyActive
        let mitm = AuroraNetworkGuard.lastMismatch
        guard frida || proxy || mitm else { return false }

        if !wroteThisLaunch {
            wroteThisLaunch = true
            write(Report(
                timestamp: ISO8601DateFormatter().string(from: Date()),
                frida: frida,
                proxy: proxy,
                mitmMismatch: mitm,
                images: aurora_protection_injected_images(),
                openPorts: ports,
                environment: environment,
                watermark: AuroraProtectionCenter.watermark,
                build: AuroraProtectionCenter.buildDigest,
                os: ProcessInfo.processInfo.operatingSystemVersionString,
                verdict: AuroraProtectionCenter.verdict.rawValue))
        }
        return frida
    }

    // MARK: - Evidence file

    private static var folder: URL {
        let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return documents.appendingPathComponent("VLIZER", isDirectory: true)
    }

    private static func write(_ report: Report) {
        let manager = FileManager.default
        try? manager.createDirectory(at: folder, withIntermediateDirectories: true)
        let stamp = report.timestamp
            .replacingOccurrences(of: ":", with: "-")
            .replacingOccurrences(of: ".", with: "-")
        let target = folder.appendingPathComponent("\(stamp).vlizer")
        if let data = try? JSONEncoder().encode(report) {
            try? data.write(to: target, options: .atomic)
        }
        trim()
        log("protection: .vlizer written frida=\(report.frida) proxy=\(report.proxy) mitm=\(report.mitmMismatch)")
    }

    private static func trim(limit: Int = 20) {
        guard let files = try? FileManager.default.contentsOfDirectory(
            at: folder, includingPropertiesForKeys: [.creationDateKey]) else { return }
        guard files.count > limit else { return }
        let sorted = files.sorted {
            let left = (try? $0.resourceValues(forKeys: [.creationDateKey]).creationDate) ?? .distantPast
            let right = (try? $1.resourceValues(forKeys: [.creationDateKey]).creationDate) ?? .distantPast
            return left < right
        }
        for file in sorted.prefix(files.count - limit) { try? FileManager.default.removeItem(at: file) }
    }
}

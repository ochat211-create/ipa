// language: Swift, file: AuroraProtectionCenter.swift, target: iOS 16+, arm64
// Single entry point for process hardening. Fail-open by design: a probe that
// cannot answer never blocks the UI. Only premium/licence work consults the
// verdict, and even then the server remains the final authority.
import Foundation

enum AuroraProtectionCenter {
    /// Baseline verdict. `compromised` still runs; it only lowers trust.
    enum Verdict: String {
        case clean
        case degraded
        case compromised
    }

    private static var started = false
    private(set) static var verdict: Verdict = .clean
    private(set) static var threats: UInt32 = 0
    private(set) static var assetIntact = true
    private(set) static var fridaSeen = false
    private(set) static var networkSignal = false

    /// Severity mapping. Signer and code changes are treated as compromised
    /// because they mean the binary is not the one that left CI; a jailbreak or
    /// an injected library is only degraded, since the sandbox chain may still
    /// work exactly as designed.
    private static func classify(_ mask: UInt32) -> Verdict {
        let hard = AuroraThreat.textModified.rawValue | AuroraThreat.foreignSigner.rawValue
        let code = AuroraVerdictVM.verdict(
            mask: mask, hardMask: hard, assetIntact: assetIntact,
            debugEntitlementBit: AuroraThreat.debugEntitlement.rawValue) ?? 1
        // Instrumentation outranks the table below. Two independent signals at
        // once cannot be a developer's machine, and this is the only path to
        // `compromised` that does not mean the binary was altered — which is
        // also why it is the only one that can be wrong about a legitimate
        // build, and why it needs a quorum rather than a single bit.
        if mask & AuroraThreat.hostile.rawValue != 0 { return .compromised }
        switch code {
        case 2: return .compromised
        case 1: return .degraded
        default: return .clean
        }
    }

    static func start() {
        guard !started else { return }
        started = true
        // Arm the C guard before any other probe runs. It snapshots the code of
        // its own functions while nothing else has had a chance to, and the
        // Swift probes below read the mask it produces. Cheap when it has
        // already run: the work sits behind a dispatch_once on the C side too.
        _ = aurora_protection_start()
        #if targetEnvironment(simulator)
        assetIntact = true
        #else
        AuroraAssetIntegrity.verify()
        let assetsOK = AuroraAssetIntegrity.isIntact
        let imagesOK = AuroraImageIntegrity.verify() == 0
        assetIntact = assetsOK && imagesOK
        #endif
        fridaSeen = AuroraFridaWatch.evaluate()
        networkSignal = AuroraNetworkGuard.proxyActive || AuroraNetworkGuard.lastMismatch
        record(aurora_protection_start(), reason: "launch")
        log("protection: verdict=\(verdict.rawValue) watermark=\(watermark) build=\(buildDigest.prefix(12))")
    }

    /// Foreground entry. Cheap probes only; static results are cached.
    static func recheck() {
        guard started else { return }
        fridaSeen = AuroraFridaWatch.evaluate() || fridaSeen
        networkSignal = AuroraNetworkGuard.proxyActive || AuroraNetworkGuard.lastMismatch
        record(aurora_protection_recheck(), reason: "foreground")
    }

    private static func record(_ mask: UInt32, reason: String) {
        let previous = verdict
        threats = mask
        verdict = classify(mask)
        if verdict != previous || !started {
            log("protection: \(reason) mask=0x\(String(mask, radix: 16)) verdict=\(verdict.rawValue)")
        }
        if mask != 0, let names = threatNames(mask) {
            log("protection: signals \(names.joined(separator: ", "))")
        }
    }

    private static func threatNames(_ mask: UInt32) -> [String]? {
        var names: [String] = []
        if mask & AuroraThreat.debugger.rawValue != 0 { names.append("debugger") }
        if mask & AuroraThreat.jailbreak.rawValue != 0 { names.append("jailbreak") }
        if mask & AuroraThreat.injectedImage.rawValue != 0 { names.append("injected-image") }
        if mask & AuroraThreat.restrictMissing.rawValue != 0 { names.append("no-restrict") }
        if mask & AuroraThreat.textModified.rawValue != 0 { names.append("text-modified") }
        if mask & AuroraThreat.foreignSigner.rawValue != 0 { names.append("foreign-signer") }
        if mask & AuroraThreat.debugEntitlement.rawValue != 0 { names.append("debug-entitlement") }
        if mask & AuroraThreat.signatureInvalid.rawValue != 0 { names.append("signature-invalid") }
        if mask & AuroraThreat.imagesModified.rawValue != 0 { names.append("images-modified") }
        if mask & AuroraThreat.frida.rawValue != 0 { names.append("frida") }
        if mask & AuroraThreat.hook.rawValue != 0 { names.append("inline-hook") }
        if mask & AuroraThreat.proxy.rawValue != 0 { names.append("proxy") }
        if mask & AuroraThreat.envInjection.rawValue != 0 { names.append("dyld-injection") }
        if mask & AuroraThreat.hostile.rawValue != 0 { names.append("hostile-instrumentation") }
        return names.isEmpty ? nil : names
    }

    /// Most recent `.vlizer` evidence file, for the diagnostics screen. Nil when
    /// nothing has tripped since launch.
    static var lastEvidence: String? {
        guard let path = zg_guard_last_evidence() else { return nil }
        return String(cString: path)
    }

    static var watermark: String { aurora_protection_watermark() }
    static var buildDigest: String { aurora_protection_build_digest() }
    static var textDigest: String? { aurora_protection_text_digest() }
    static var manifestDigest: String? { aurora_protection_manifest_digest() }
    static var injectedImages: [String] { aurora_protection_injected_images() }
    static var isDebugged: Bool { aurora_protection_is_debugged() }

    /// Premium work is refused only when the binary itself has been altered.
    /// A debugger attached to a CI build, or a jailbroken device, still gets the
    /// full feature set.
    static var allowsPremiumWork: Bool { verdict != .compromised }

    /// One-line environment for crash reports and the diagnostics screen.
    static var environment: String {
        "watermark=\(watermark) build=\(buildDigest) threats=0x\(String(threats, radix: 16))"
    }
}

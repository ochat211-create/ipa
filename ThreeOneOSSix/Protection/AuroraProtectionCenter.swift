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
        let hard = AuroraThreat.textModified.rawValue | AuroraThreat.foreignSigner.rawValue |
            AuroraThreat.textDigest.rawValue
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
        log("p: \(verdict.rawValue) \(watermark)")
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
        // No signal names here on purpose. The previous version logged a
        // human-readable list ("frida, inline-hook, proxy"), which put the whole
        // bit-to-probe mapping in the shipped binary for anyone with `strings`.
        if verdict != previous {
            log("p: \(reason) \(verdict.rawValue)")
        }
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
    ///
    /// The decision is taken in the C gate, not here. While it was this property,
    /// stubbing one Swift method returned `true` and every probe in the guard
    /// kept running for nothing.
    static var allowsPremiumWork: Bool {
        zg_gate_allow(UInt32(ZGGateOpPremium)) && verdict != .compromised
    }

    /// One-line environment for crash reports and the diagnostics screen.
    static var environment: String {
        "watermark=\(watermark) build=\(buildDigest) threats=0x\(String(threats, radix: 16))"
    }
}

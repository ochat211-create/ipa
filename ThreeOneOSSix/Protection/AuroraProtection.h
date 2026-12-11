// language: Objective-C, file: AuroraProtection.h, target: iOS 16+, arm64
// Process-wide hardening probes. Every probe records a bit and returns; none of
// them terminates the process, so an unexpected result degrades a score instead
// of killing a working app.
#ifndef AuroraProtection_h
#define AuroraProtection_h

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_OPTIONS(uint32_t, AuroraThreat) {
    AuroraThreatNone            = 0,
    AuroraThreatDebugger        = 1u << 0,
    AuroraThreatJailbreak       = 1u << 1,
    AuroraThreatInjectedImage   = 1u << 2,
    AuroraThreatRestrictMissing = 1u << 3,
    AuroraThreatTextModified    = 1u << 4,
    AuroraThreatForeignSigner   = 1u << 5,
    AuroraThreatDebugEntitlement = 1u << 6,
    AuroraThreatSignatureInvalid = 1u << 7,
    AuroraThreatImagesModified = 1u << 8,
    /// Instrumentation. These come from the C guard core, not from this file.
    AuroraThreatFrida          = 1u << 9,
    AuroraThreatHook           = 1u << 10,
    AuroraThreatProxy          = 1u << 11,
    AuroraThreatEnvInjection   = 1u << 12,
    /// Set only when two or more instrumentation signals agree. A single bit is
    /// a developer's machine; two at once is somebody working on the binary.
    AuroraThreatHostile        = 1u << 13,
    /// `__TEXT,__text` no longer matches the digest baked in after the build.
    /// Carried by the C guard rather than by the Info.plist comparison, so the
    /// baseline lives in the binary and not in a plist an attacker can rewrite.
    AuroraThreatTextDigest     = 1u << 14,
    /// Executable and writable mapping in this process: dump or hook arena.
    AuroraThreatRWXMemory      = 1u << 15,
    /// A guard function resolved outside the main executable image.
    AuroraThreatSelfImage      = 1u << 16,
};

/// Runs the static probes once. Safe to call more than once; later calls return
/// the cached mask.
uint32_t aurora_protection_start(void);

/// Re-runs the cheap runtime probes (debugger, injected images). Used on
/// foreground entry, where a freshly attached debugger becomes visible.
uint32_t aurora_protection_recheck(void);

/// Cached mask from the last probe.
uint32_t aurora_protection_threats(void);

/// YES when the last probe set `bit`.
BOOL aurora_protection_has(AuroraThreat bit);

/// Per-copy identifier from Info.plist (AuroraWatermark).
NSString *aurora_protection_watermark(void);

/// SHA-256 of the running `__text` section, lowercase hex. Nil when the image
/// header cannot be parsed.
NSString *_Nullable aurora_protection_text_digest(void);

/// SHA-256 of the embedded asset manifest file, lowercase hex. Nil when the
/// manifest is absent.
NSString *_Nullable aurora_protection_manifest_digest(void);

/// Stable per-build digest: bundle id + build salt + text digest.
NSString *aurora_protection_build_digest(void);

/// YES when the running code passes a strict signature validation. An unsigned
/// development build also returns NO; callers gate on the profile presence.
BOOL aurora_protection_signature_valid(void);

/// Loaded bundle images with the SHA-256 of their on-disk copy:
/// `@[@{@"path": ..., @"sha256": ...}]`. System images are excluded.
NSArray<NSDictionary<NSString *, NSString *> *> *aurora_protection_bundle_images(void);

/// YES when the process is traced.
BOOL aurora_protection_is_debugged(void);

/// Names of loaded images that live outside the bundle and outside the system
/// prefixes (Substrate, Frida, Substitute, libhooker, ElleKit, Cycript).
NSArray<NSString *> *aurora_protection_injected_images(void);

/// Reports a runtime event to the log with the debug gate applied.
void aurora_protection_log(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);

NS_ASSUME_NONNULL_END

#endif /* AuroraProtection_h */

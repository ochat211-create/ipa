// language: Objective-C, file: ProtectionConfig.h, target: iOS 16+, arm64
// Compile-time values baked by scripts/harden_ipa.sh. Empty strings and empty
// arrays are deliberate: an unsigned development build must still compile and
// run, and every check that depends on a missing value fails open.
#ifndef ProtectionConfig_h
#define ProtectionConfig_h

// Team identifier of the certificate that produced the build. Empty disables
// signer pinning. Set by `harden_ipa.sh --team-id`.
#ifndef AURORA_TEAM_ID
#define AURORA_TEAM_ID ""
#endif

// SHA-256 (lowercase hex) of the DER-encoded signing certificate. Comma
// separated; several are allowed so a certificate rotation does not brick an
// already-distributed build. Empty disables the pin.
#ifndef AURORA_CERT_SHA256
#define AURORA_CERT_SHA256 ""
#endif

// Per-copy identifier written into Info.plist as AuroraWatermark.
#ifndef AURORA_WATERMARK
#define AURORA_WATERMARK "unwatermarked"
#endif

// Salt mixed into the per-build diversification digest.
#ifndef AURORA_BUILD_SALT
#define AURORA_BUILD_SALT "0"
#endif

// Minimum app version enforced from the server. Empty means no floor.
#ifndef AURORA_MIN_VERSION
#define AURORA_MIN_VERSION ""
#endif

#endif /* ProtectionConfig_h */

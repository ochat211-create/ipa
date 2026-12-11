// language: C, file: ZGLicense.h, target: iOS 16+, arm64
//
// Licence evaluation, in C, with the policy executed by the VM.
//
// Before this file existed the whole check was `AuroraLicenseToken.verify` in
// Swift: a single method, reachable by symbol, whose body a one-line override
// could replace with `return`. Everything else in the protection layer then
// kept working perfectly for an attacker who had done nothing to it.
//
// The split now is:
//
//   ZGCrypto.c    Ed25519 verification, so the signature is checked in the same
//                 language the gate is written in
//   ZGLicense.c   compact JWS parsing, claim extraction, host functions
//   ZGVM.c        the policy itself: which bindings are mandatory, the clock
//                 skew allowance, the expiry rule, the grace window, the tier
//                 requirements
//
// A caller gets one of three answers, and the only one that unlocks paid
// features is ZGLicenseGranted.
#ifndef ZG_LICENSE_H
#define ZG_LICENSE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    /// No usable grant: bad signature, wrong binding, expired past grace,
    /// unknown tier, or the program image failed to load.
    ZGLicenseDenied = 0,
    /// Valid grant for this device, this build, this nonce, inside its window.
    ZGLicenseGranted = 1,
    /// Cryptographically valid but stale: expiry passed inside the offline grace
    /// window. Paid features stay usable, the UI is expected to say so and to
    /// keep trying to refresh.
    ZGLicenseGrace = 2,
} ZGLicenseVerdict;

/// Claim identifiers, shared with the assembly source of the VM program.
/// The numbering is an ABI: tools/zaka-vm/programs/entitlement.zvm uses the
/// same numbers, and changing one without the other silently changes policy.
typedef enum {
    ZGLicenseFieldIss = 0,
    ZGLicenseFieldAud = 1,
    ZGLicenseFieldSub = 2,
    ZGLicenseFieldBuild = 3,
    ZGLicenseFieldNonce = 4,
    ZGLicenseFieldTier = 5,
    ZGLicenseFieldIat = 6,
    ZGLicenseFieldExp = 7,
} ZGLicenseField;

/// Dynamic binding slots for the `compare against a runtime value` host call.
typedef enum {
    ZGLicenseSlotDeviceKeyHash = 0,
    ZGLicenseSlotBuild = 1,
    ZGLicenseSlotNonce = 2,
} ZGLicenseSlot;

/// Loads `Aurora.zvm` from the bundle and registers the host table. Idempotent;
/// safe to call from several threads. Returns false when the asset is missing
/// or fails authentication, which turns every later evaluation into a denial.
bool zg_license_install(void);

/// Drops the loaded program and any cached verdict. Tests only.
void zg_license_reset(void);

/// Verifies `jws` and runs the entitlement program.
///
///   jws                compact JWS, `header.payload.signature`
///   device_key_hash    hex SHA-256 of the device public key (the `sub` claim)
///   build              build digest the grant must be bound to
///   nonce              the single-use nonce the server echoed back
///   now_unix           caller's clock, seconds since epoch
///
/// Any NULL argument is treated as a denial, never as "skip the check".
int32_t zg_license_evaluate(const char *jws,
                            const char *device_key_hash,
                            const char *build,
                            const char *nonce,
                            int64_t now_unix);

/// True when the last evaluation inside this process produced a grant at or
/// above `ZGLicenseGrace` for this exact build. Used by the gate, not by callers.
bool zg_license_stamp_valid(const char *build, int64_t now_unix);

/// Records a grant stamp binding the verdict to `build` and `now_unix`.
bool zg_license_record(const char *build, int32_t verdict, int64_t now_unix);

/// Absolute path/bytes length of the loaded program, for the release check.
size_t zg_license_program_size(void);

#ifdef __cplusplus
}
#endif

#endif /* ZG_LICENSE_H */

// language: C, file: ZGGuard.h, target: iOS 16+, arm64
//
// Runtime guard core. Every check here is C, has no Objective-C or Swift in the
// call path, and returns a bit instead of killing the process: a false positive
// must cost a score, never a launch.
//
// The reason this layer is C and not Swift is not taste. A Swift method is
// reachable through reflection metadata and a Swift symbol, so an injected
// library can stub it in one line without touching a single byte of real code.
// A static C function addressed through a function pointer, with its first
// instructions checksummed against a snapshot taken at install time, costs the
// attacker a patch per function and a second patch to silence the check.
//
// All marker strings live encrypted in ZGUtil.c and are decoded into one static
// buffer at install time, so `strings` on the binary does not list what is
// being looked for.
#ifndef ZG_GUARD_H
#define ZG_GUARD_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint32_t ZGSignal;

enum {
    ZGSignalNone             = 0,
    ZGSignalDebugger         = 1u << 0,
    ZGSignalFridaImage       = 1u << 1,
    ZGSignalFridaThread      = 1u << 2,
    ZGSignalFridaPort        = 1u << 3,
    ZGSignalFridaEnvironment = 1u << 4,
    ZGSignalFridaSymbol      = 1u << 5,
    ZGSignalInlineHook       = 1u << 6,
    ZGSignalProxy            = 1u << 7,
    ZGSignalEnvInjection     = 1u << 8,
    /// Code bytes differ from the digest baked in after the build.
    ZGSignalTextModified     = 1u << 9,
    /// Executable + writable mapping owned by this process: dump or hook page.
    ZGSignalRWXRegion        = 1u << 10,
    /// A guard function resolves outside the main executable image.
    ZGSignalSelfImage        = 1u << 11,
};

/// Bits that only show up when something is instrumenting the running process.
/// Two of them at once is not a configuration mistake, it is someone working on
/// the binary; one of them alone is still allowed to be a developer's Mac.
#define ZG_INSTRUMENTATION_BITS \
    (ZGSignalDebugger | ZGSignalFridaImage | ZGSignalFridaThread | \
     ZGSignalFridaPort | ZGSignalFridaEnvironment | ZGSignalFridaSymbol | \
     ZGSignalInlineHook | ZGSignalRWXRegion | ZGSignalSelfImage)

/// Bits that mean the code itself is no longer the code that was built. These
/// are not instrumentation, so they do not need a quorum.
#define ZG_HARD_BITS (ZGSignalTextModified)

/// Everything the gate refuses on. A single Frida or hook bit is enough here:
/// the gate guards paid features, and a paid feature running under an
/// instrumented process is the case this layer exists for.
///
/// `ZGSignalDebugger` is deliberately absent. A debugger alone is a developer
/// with Xcode attached, and the exception-port probe cannot tell that apart from
/// an actual attach; refusing on it would lock out legitimate builds. A debugger
/// that patches code trips the prologue snapshot, which is in this set.
#define ZG_GATE_DENY_BITS \
    (ZG_HARD_BITS | ZGSignalFridaImage | ZGSignalFridaThread | ZGSignalFridaPort | \
     ZGSignalFridaEnvironment | ZGSignalFridaSymbol | ZGSignalInlineHook | \
     ZGSignalSelfImage)

/// Arms the guard: decodes the marker table, snapshots the code of every probe
/// (so a later inline hook is visible), runs a full probe and starts the
/// watchdog. Idempotent. `watermark` and `buildSalt` are the per-build values
/// from the packaged Info.plist; both may be NULL.
ZGSignal zg_guard_install(const char *watermark, const char *buildSalt);

/// Full probe. Also writes an evidence file when anything trips.
ZGSignal zg_guard_probe(void);

/// Cheap subset used on foreground entry: debugger, thread names, hooked code.
/// No socket work, no dyld walk: this can run on the main thread.
ZGSignal zg_guard_quick_probe(void);

/// Last mask produced by either probe.
ZGSignal zg_guard_signals(void);

/// YES when at least two instrumentation bits are set at the same time.
bool zg_guard_hostile(void);

/// YES when any Frida-specific bit is set. Thin accessor so the Swift layer does
/// not have to assemble the mask itself and drift out of sync with this header.
bool zg_guard_frida_seen(void);

/// Forces an evidence write even without a fresh signal, used when the app is
/// about to lose the process (crash handler, background expiry).
void zg_guard_note_evidence(const char *reason);

/// Absolute path of the most recent evidence file, or NULL.
const char *zg_guard_last_evidence(void);

/// Build-derived 32-bit seed: watchdog interval, evidence name, seal key.
uint32_t zg_guard_seed(void);

/// Stops the watchdog. The probes stay usable; this exists for tests.
void zg_guard_stop(void);

// MARK: - Authoritative gate
//
// The premium decision used to live in Swift, which meant one patched method
// returned `true` and every probe in this file could keep running uselessly.
// The decision now lives here: `zg_gate_open` runs the cheap probes, folds the
// hard bits and the hook snapshot into a verdict, and returns a 64-bit token
// derived from a per-process random key. `zg_gate_check` recomputes and compares
// it in constant time, so a caller cannot upgrade a refusal into an approval by
// returning a boolean of its own.
//
// This is still client-side code: somebody who can patch this file can patch the
// gate too. What it removes is the single-method bypass, which is the cheap one.

typedef uint64_t ZGToken;

enum {
    ZGGateOpPremium = 1,
    ZGGateOpLicense = 2,
    ZGGateOpVPN     = 3,
};

/// Non-zero when the operation is allowed at this moment, zero when refused.
ZGToken zg_gate_open(uint32_t op);

/// Re-evaluates the gate and compares the token in constant time.
bool zg_gate_check(uint32_t op, ZGToken token);

/// Convenience for call sites that only need the boolean: opens and immediately
/// verifies, so the caller never holds a token it could forge by returning true.
bool zg_gate_allow(uint32_t op);

/// Drops the cached decision. The next call re-runs the probes.
void zg_gate_revoke(void);

// MARK: - Licence gate
//
// The grant check used to be `AuroraLicenseToken.verify` in Swift. It is now
// split: ZGCrypto.c verifies the Ed25519 signature, ZGLicense.c parses the
// claims, and the entitlement policy runs as bytecode in ZGVM.c. This pair is
// the only way to obtain a licence token, and the token is minted here, so a
// caller that lies about the verdict cannot produce one.
//
// The verdict itself is one of:
//   0 denied, 1 granted, 2 granted with grace (inside the offline window).

/// Evaluates `jws` and, when the grant is usable, returns a token bound to it.
/// Returns 0 when the grant is denied, malformed, or the program image failed
/// to load — a broken asset must refuse, never fall through to allow.
ZGToken zg_gate_open_license(const char *jws,
                             const char *device_key_hash,
                             const char *build,
                             const char *nonce,
                             int64_t now_unix);

/// Re-derives the licence token and compares it in constant time.
bool zg_gate_check_license(ZGToken token);

/// Last verdict produced by `zg_gate_open_license`, without re-running the
/// checks: 0 denied, 1 granted, 2 grace. Read-only, for UI and logging.
int32_t zg_gate_license_verdict(void);

// MARK: - Session access seal
//
// The licence verdict has always come from the server, but nothing in C ever
// saw it: every call site asked Swift `isAuthenticated`, so one patched property
// opened the paid surface without a key. The session store now hands the
// server-confirmed session to `zg_access_stamp`; paid call sites then ask this
// file for an operation token, which is minted only while that seal is live.
//
// Patching a Swift boolean no longer helps: no stamp means no token, and the
// token cannot be produced outside this process.

enum {
    /// No stamp at all: nothing has confirmed a session in this process.
    ZGAccessNone = 0,
    /// Seal present and the session has not expired.
    ZGAccessLive = 1,
    /// Seal present but the session expiry has passed.
    ZGAccessStale = 2,
};

enum {
    ZGAccessOpPremium = 1,
    ZGAccessOpVPN     = 2,
    /// Tools opened from the UI at arbitrary times: live seal, hour-wide window.
    ZGAccessOpTools   = 3,
};

/// Records a server-confirmed session. Called by the session store immediately
/// after activate/heartbeat succeeds. Returns false for a NULL, empty, oversized
/// or already-expired session — a broken stamp must refuse, never fall through.
bool zg_access_stamp(const char *session_token,
                     const char *hwid,
                     const char *build,
                     int64_t expires_unix);

/// Non-zero when the operation is allowed: the guard has not fired, the seal is
/// live, and for paid operations it was refreshed inside the short window.
ZGToken zg_access_open(uint32_t op);

/// Re-derives the token and compares it in constant time.
bool zg_access_check(uint32_t op, ZGToken token);

/// Convenience: open and immediately verify.
bool zg_access_allow(uint32_t op);

/// Drops the seal. Called on sign-out, key rejection and session expiry.
void zg_access_clear(void);

/// 0 none, 1 live, 2 stale. Read-only, for the root view.
int32_t zg_access_state(void);

/// Seconds until the sealed session expires, 0 when there is none.
int64_t zg_access_remaining(void);

// MARK: - Sealed runtime strings
//
// Endpoints and other identifiers that used to sit in the Swift binary as plain
// literals. They are stored XOR-sealed in the guard and decoded on first use, so
// `strings` on the shipped image does not name the licence host. Regenerate with
// `scripts/seal_runtime_strings.py --set ...`.

typedef enum {
    ZGSealedLicenseURL = 0,
    ZGSealedStatusURL,
    ZGSealedCount
} ZGSealedID;

/// Decoded string for `id`, or "" when the table does not carry it.
const char *zg_sealed(uint32_t id);

#ifdef __cplusplus
}
#endif

#endif /* ZG_GUARD_H */

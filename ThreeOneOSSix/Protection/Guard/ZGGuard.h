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

#include <stdint.h>
#include <stdbool.h>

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
};

/// Bits that only show up when something is instrumenting the running process.
/// Two of them at once is not a configuration mistake, it is someone working on
/// the binary; one of them alone is still allowed to be a developer's Mac.
#define ZG_INSTRUMENTATION_BITS \
    (ZGSignalDebugger | ZGSignalFridaImage | ZGSignalFridaThread | \
     ZGSignalFridaPort | ZGSignalFridaEnvironment | ZGSignalFridaSymbol | \
     ZGSignalInlineHook)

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

#ifdef __cplusplus
}
#endif

#endif /* ZG_GUARD_H */

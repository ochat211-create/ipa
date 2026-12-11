// language: C, file: ZGInternal.h, target: iOS 16+, arm64
//
// Shared declarations for the guard translation units. Not part of the Swift
// bridging surface: only ZGGuard.h is imported there, so the probe layout and
// the evidence format stay private to this directory.
#ifndef ZG_INTERNAL_H
#define ZG_INTERNAL_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "ZGGuard.h"

#ifdef __cplusplus
extern "C" {
#endif

// MARK: - Sealed strings

/// Index into the encrypted marker table, in the exact order the bytes were
/// sealed. Adding an entry here without resealing the blob in ZGUtil.c returns
/// an empty string, which every caller treats as "marker absent".
typedef enum {
    ZGStrFrida = 0,
    ZGStrGadget,
    ZGStrGumJS,
    ZGStrGMain,
    ZGStrGDbus,
    ZGStrPoolSpawner,
    ZGStrLinjector,
    ZGStrSubstrate,
    ZGStrSubstitute,
    ZGStrLibhooker,
    ZGStrEllekit,
    ZGStrCycript,
    ZGStrFridaSymbol,
    ZGStrFridaEnv,
    ZGStrFridaServerEnv,
    ZGStrDyldInsert,
    ZGStrDyldLibrary,
    ZGStrDyldFramework,
    ZGStrHttpProxy,
    ZGStrHttpsProxy,
    ZGStrScoped,
    ZGStrMobileSubstrate,
    ZGStrTweakInject,
    ZGStrVarPath,
    ZGStrCount
} ZGStringID;

/// Decodes the table on first use and returns a pointer to a static buffer that
/// lives for the process lifetime.
const char *zg_str(ZGStringID id);

// MARK: - Digest

typedef struct {
    uint32_t state[8];
    uint64_t length;
    uint8_t block[64];
    size_t used;
} zg_sha256_ctx;

void zg_sha256_init(zg_sha256_ctx *ctx);
void zg_sha256_update(zg_sha256_ctx *ctx, const void *bytes, size_t length);
void zg_sha256_finish(zg_sha256_ctx *ctx, uint8_t out[32]);
void zg_sha256(const void *bytes, size_t length, uint8_t out[32]);
void zg_hmac_sha256(const void *key, size_t keyLength,
                    const void *message, size_t messageLength,
                    uint8_t out[32]);
void zg_hex(const uint8_t *bytes, size_t length, char *out, size_t capacity);

// MARK: - Small helpers

/// Case-insensitive substring test. Both arguments must be non-NULL.
bool zg_contains_ci(const char *haystack, const char *needle);

/// Appends `text` to `out` escaped for a JSON string literal. Returns the number
/// of bytes written excluding the terminator, truncated to `capacity`.
size_t zg_json_escape(const char *text, char *out, size_t capacity);

/// UTC timestamp as `YYYY-MM-DDTHH:MM:SSZ`.
void zg_now_iso8601(char *out, size_t capacity);

/// Monotonic milliseconds, used for evidence rate limiting.
uint64_t zg_uptime_ms(void);

/// FNV-1a over a byte range, seeded.
uint32_t zg_fnv1a(const void *bytes, size_t length, uint32_t seed);

// MARK: - Probes

ZGSignal zg_probe_debugger(void);
ZGSignal zg_probe_frida_images(uint8_t *count);
ZGSignal zg_probe_frida_threads(uint8_t *count);
ZGSignal zg_probe_frida_ports(uint8_t *count);
ZGSignal zg_probe_frida_environment(void);
ZGSignal zg_probe_frida_symbol(void);
ZGSignal zg_probe_proxy(void);
ZGSignal zg_probe_environment_injection(void);
ZGSignal zg_probe_self_image(uint8_t *count);

// MARK: - Tamper

/// SHA-256 over `__TEXT,__text` of the main image. False when the image header
/// cannot be parsed.
bool zg_text_digest(uint8_t out[32]);

/// The digest baked in after the build, or false when the slot was never
/// patched (an unsigned local build), in which case the check stays silent.
bool zg_text_expected(uint8_t out[32]);

/// 1 = match, 0 = mismatch, -1 = no baseline to compare against.
int zg_text_state(void);

/// Executable and writable mappings inside this process.
ZGSignal zg_probe_rwx(uint8_t *count);

// MARK: - Hook snapshot

/// Captures the first instructions of every guarded function. Called once from
/// zg_guard_install before any external code can run.
void zg_hook_snapshot(void);

/// Compares every guarded function against its snapshot.
ZGSignal zg_hook_check(uint8_t *modifiedCount);

// MARK: - Evidence

/// One probe run, flattened. Deliberately holds counts rather than names: the
/// evidence file is readable from the app container by whoever is attacking the
/// binary, and a file that names the probe that fired is a map to it. The bit
/// to probe mapping lives in docs/binary-protection.md.
typedef struct {
    ZGSignal signals;
    uint8_t imageCount;
    uint8_t threadCount;
    uint8_t portCount;
    uint8_t hookCount;
    uint8_t rwxCount;
    bool proxy;
    bool debugger;
    bool hostile;
    char reason[40];
} ZGReport;

/// Writes one `.vlizer` file into every evidence directory, rate limited so a
/// watchdog tick cannot fill the container.
void zg_evidence_write(const ZGReport *report);

/// Per-build values written into the evidence body and mixed into its seal.
void zg_evidence_configure(const char *watermark, const char *buildSalt);

/// Clears the rate limiter so the next write always lands. Used by crash and
/// background-expiry hooks where there is exactly one chance to record the state.
void zg_evidence_force(void);

/// Absolute path of the most recently written evidence file, or NULL.
const char *zg_evidence_last_path(void);

// MARK: - Report assembly

/// Fills `report` from a freshly computed mask.
void zg_report_build(ZGReport *report, ZGSignal signals, const char *reason,
                     uint8_t images, uint8_t threads, uint8_t ports,
                     uint8_t hooks);

#ifdef __cplusplus
}
#endif

#endif /* ZG_INTERNAL_H */

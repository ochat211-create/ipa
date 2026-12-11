// language: C, file: ZGGate.c, target: iOS 16+, arm64
//
// The authoritative premium gate, in C.
//
// Why this file exists: while the decision lived in Swift, `allowsPremiumWork`
// was one method, reachable through Swift metadata, and stubbing it to `true`
// made every probe in the guard decorative. The decision now sits behind a token
// that only this file can mint: `zg_gate_open` folds the probe mask, the code
// digest and the hook snapshot into a verdict, then returns a 64 bit value
// derived from a random per-process key. `zg_gate_check` recomputes it and
// compares in constant time. A patched Swift method can still return `true`, but
// it cannot produce a token that verifies, so the call sites that check one keep
// working as intended.
//
// This is still client-side code and a determined attacker can patch it. What it
// removes is the one-line bypass, which is the one that actually gets used.
//
// The decision itself is written as a flat state machine with a single switch:
// no early returns, no readable `if (a && b)` ladder, so a decompiler does not
// hand back the policy on one screen.
#include "ZGInternal.h"
#include "ZGLicense.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if !defined(__APPLE__)
#include <sys/random.h>
#endif

// MARK: - Sealed runtime strings
//
// Endpoints used to be plain literals in the Swift binary, which meant the
// licence host was visible in `strings` and a redirect of that domain was the
// whole attack. They are stored XOR-sealed here and decoded on first use.
// Regenerate with:
//
//     python3 scripts/seal_runtime_strings.py --set "https://host/v2/license,https://host/status"
//
// The order must match ZGSealedID in ZGGuard.h.

static const uint8_t kSealedRuntime[] = {
    0x4f, 0x46, 0x49, 0x38, 0x20, 0x64, 0x46, 0x5b, 0x4b, 0xb9, 0xb8, 0x91,
    0x9e, 0x80, 0xec, 0xf8, 0xe3, 0xcf, 0xdf, 0xc9, 0x3a, 0x20, 0x6a, 0x57,
    0x43, 0x53, 0x35, 0x7e, 0x32, 0x09, 0x5e, 0x1d, 0xf7, 0xfb, 0xb2, 0xde,
    0x82, 0x91, 0xa0, 0xa4, 0xbe, 0xc5, 0x83, 0x32, 0x24, 0x7a, 0x48, 0x4f,
    0x52, 0x2c, 0x3e, 0x3d, 0x63, 0x06, 0x0d, 0xf0, 0xff, 0xe9, 0x9f, 0x9f,
    0x94, 0xf2, 0xe2, 0xf1, 0xd6, 0xc7, 0xcb, 0x25, 0x27, 0x2a, 0x04, 0x06,
    0x0e, 0x73, 0x7b, 0x13, 0x18, 0x1a, 0xe8, 0xfc, 0xb9, 0xcb, 0xc2, 0x97,
    0xa2, 0xbe, 0xb0, 0xcb, 0x99, 0xcb, 0x2a, 0x79, 0x6b, 0x47, 0x1e, 0x4f,
    0x33, 0x33, 0x29, 0x1d, 0x00, 0x7e,
};

static char gRuntime[sizeof(kSealedRuntime)];
static bool gRuntimeReady = false;
static pthread_mutex_t gRuntimeLock = PTHREAD_MUTEX_INITIALIZER;

static uint8_t zg_runtime_key(size_t index) {
    return (uint8_t)((0x27 + index * 11) & 0xff);
}

static void zg_runtime_init(void) {
    for (size_t index = 0; index < sizeof(kSealedRuntime); index++) {
        gRuntime[index] = (char)(kSealedRuntime[index] ^ zg_runtime_key(index));
    }
    if (sizeof(gRuntime) > 0) gRuntime[sizeof(gRuntime) - 1] = '\0';
    gRuntimeReady = true;
}

const char *zg_sealed(uint32_t id) {
    pthread_mutex_lock(&gRuntimeLock);
    if (!gRuntimeReady) zg_runtime_init();
    const char *cursor = gRuntime;
    const char *limit = gRuntime + sizeof(gRuntime);
    for (uint32_t index = 0; index < id; index++) {
        size_t length = strnlen(cursor, (size_t)(limit - cursor));
        if (cursor + length >= limit) { pthread_mutex_unlock(&gRuntimeLock); return ""; }
        cursor += length + 1;
    }
    const char *result = cursor < limit ? cursor : "";
    pthread_mutex_unlock(&gRuntimeLock);
    return result;
}

// MARK: - Key and clock

static uint8_t gGateKey[32];
static bool gGateReady = false;
static pthread_mutex_t gGateLock = PTHREAD_MUTEX_INITIALIZER;

static bool gDecisionValid = false;
static bool gDecisionAllowed = false;
static uint64_t gDecisionAtMs = 0;
static uint64_t gTextCheckedAtMs = 0;
static int gTextState = -1;

#define ZG_GATE_WINDOW_SECONDS 45
#define ZG_GATE_CACHE_MS 1500
#define ZG_GATE_TEXT_CACHE_MS 120000

static uint64_t zg_gate_now_ms(void) {
    struct timespec now;
    memset(&now, 0, sizeof(now));
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)(now.tv_nsec / 1000000);
}

static void zg_gate_prepare(void) {
    if (gGateReady) return;
    gGateReady = true;

#if defined(__APPLE__)
    // arc4random_buf is in libSystem on every iOS version this app supports and
    // cannot fail, so the key never depends on an entropy call succeeding.
    arc4random_buf(gGateKey, sizeof(gGateKey));
    return;
#else
    size_t filled = 0;
#if defined(__linux__)
    filled = getentropy(gGateKey, sizeof(gGateKey)) == 0 ? sizeof(gGateKey) : 0;
#endif
    if (filled == sizeof(gGateKey)) return;
#endif

    // getentropy is unavailable on this build. Mix whatever is cheap and local
    // so the key is still per-process rather than a constant.
    uint64_t material = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32) ^
                        (uint64_t)(uintptr_t)&gGateKey ^ (uint64_t)zg_guard_seed();
    for (size_t index = 0; index < sizeof(gGateKey); index++) {
        material = material * 6364136223846793005ull + 1442695040888963407ull;
        gGateKey[index] = (uint8_t)(material >> 33);
    }
}

// MARK: - Decision
//
// One state variable, one switch. Every branch writes the next state instead of
// returning, so the sequence of checks is not a nested conditional a reader can
// follow top to bottom.

typedef enum {
    ZGStepEnter = 0,
    ZGStepProbe,
    ZGStepText,
    ZGStepHostile,
    ZGStepImage,
    ZGStepAllow,
    ZGStepDeny,
} ZGStep;

static bool zg_gate_evaluate(uint64_t now) {
    ZGStep step = ZGStepEnter;
    bool allowed = false;

    for (uint32_t guard = 0; guard < 12; guard++) {
        switch (step) {
        case ZGStepEnter:
            step = ZGStepProbe;
            break;

        case ZGStepProbe: {
            // Debugger, thread names and the prologue snapshot. Cheap enough to
            // run behind the decision cache.
            ZGSignal signals = zg_guard_quick_probe();
            signals |= zg_probe_self_image(NULL);
            if ((signals & ZG_GATE_DENY_BITS) != 0) {
                step = ZGStepDeny;
            } else {
                step = zg_guard_hostile() ? ZGStepDeny : ZGStepText;
            }
            break;
        }

        case ZGStepText: {
            if (gTextCheckedAtMs == 0 || now - gTextCheckedAtMs > ZG_GATE_TEXT_CACHE_MS) {
                gTextState = zg_text_state();
                gTextCheckedAtMs = now;
            }
            // -1 means the build carries no baseline. Silence, not a refusal.
            step = (gTextState == 0) ? ZGStepDeny : ZGStepHostile;
            break;
        }

        case ZGStepHostile:
            step = zg_guard_hostile() ? ZGStepDeny : ZGStepImage;
            break;

        case ZGStepImage:
            // A hard bit means the bytes on disk are not the bytes that were
            // built; that is not a developer machine, it is a modified binary.
            step = ((zg_guard_signals() & ZG_HARD_BITS) != 0) ? ZGStepDeny : ZGStepAllow;
            break;

        case ZGStepAllow:
            allowed = true;
            step = ZGStepDeny;
            break;

        case ZGStepDeny:
            guard = 12;
            break;
        }
    }
    return allowed;
}

static bool zg_gate_current(void) {
    zg_gate_prepare();

    uint64_t now = zg_gate_now_ms();
    pthread_mutex_lock(&gGateLock);
    if (!gDecisionValid || now - gDecisionAtMs > ZG_GATE_CACHE_MS) {
        gDecisionAllowed = zg_gate_evaluate(now);
        gDecisionAtMs = now;
        gDecisionValid = true;
    }
    bool allowed = gDecisionAllowed;
    pthread_mutex_unlock(&gGateLock);
    return allowed;
}

// MARK: - Token

static uint64_t zg_gate_token(uint32_t op, uint64_t window) {
    uint8_t message[16];
    for (size_t index = 0; index < 8; index++) {
        message[index] = (uint8_t)(window >> (56 - index * 8));
    }
    for (size_t index = 0; index < 4; index++) {
        message[8 + index] = (uint8_t)(op >> (24 - index * 8));
    }
    // The build seed ties the token to this binary, so a token minted by another
    // copy of the app (or by a re-signed clone) does not verify here.
    uint32_t seed = zg_guard_seed();
    for (size_t index = 0; index < 4; index++) {
        message[12 + index] = (uint8_t)(seed >> (24 - index * 8));
    }

    uint8_t digest[32];
    zg_hmac_sha256(gGateKey, sizeof(gGateKey), message, sizeof(message), digest);

    uint64_t value = 0;
    for (size_t index = 0; index < 8; index++) {
        value = (value << 8) | digest[index];
    }
    return value == 0 ? 1 : value;
}

static uint64_t zg_gate_window(void) {
    uint64_t now = zg_gate_now_ms();
    return now / (uint64_t)(ZG_GATE_WINDOW_SECONDS * 1000);
}

ZGToken zg_gate_open(uint32_t op) {
    if (op == 0) return 0;
    if (!zg_gate_current()) return 0;
    return zg_gate_token(op, zg_gate_window());
}

bool zg_gate_check(uint32_t op, ZGToken token) {
    if (op == 0 || token == 0) return false;
    if (!zg_gate_current()) return false;

    uint64_t window = zg_gate_window();
    uint64_t expected = zg_gate_token(op, window);
    uint64_t previous = zg_gate_token(op, window > 0 ? window - 1 : 0);

    uint64_t first = expected ^ token;
    uint64_t second = previous ^ token;

    // Constant time over both candidates: accumulate each difference fully, then
    // test once. The previous version folded the two candidates with AND, which
    // accepted a token that differed from both in the *same* byte with disjoint
    // bits (expected ^ 1 passed). Accumulating separately is the fix.
    uint8_t differenceFirst = 0;
    uint8_t differenceSecond = 0;
    for (size_t index = 0; index < 8; index++) {
        differenceFirst |= (uint8_t)((first >> (index * 8)) & 0xff);
        differenceSecond |= (uint8_t)((second >> (index * 8)) & 0xff);
    }
    return differenceFirst == 0 || differenceSecond == 0;
}

bool zg_gate_allow(uint32_t op) {
    ZGToken token = zg_gate_open(op);
    return token != 0 && zg_gate_check(op, token);
}

void zg_gate_revoke(void) {
    pthread_mutex_lock(&gGateLock);
    gDecisionValid = false;
    gTextCheckedAtMs = 0;
    pthread_mutex_unlock(&gGateLock);
}


// MARK: - Licence gate
//
// The verdict comes from ZGLicense.c, which runs the entitlement program. All
// this adds is the token: a caller that patches its own check to `return true`
// still cannot produce a value that verifies here, so call sites that hold a
// token keep behaving as built.

static int32_t gLicenseVerdict = ZGLicenseDenied;
static pthread_mutex_t gLicenseLock = PTHREAD_MUTEX_INITIALIZER;

ZGToken zg_gate_open_license(const char *jws,
                             const char *device_key_hash,
                             const char *build,
                             const char *nonce,
                             int64_t now_unix) {
    if (!jws || !device_key_hash || !build || !nonce) return 0;
    // Instrumented process: no paid grant is minted while the guard has fired.
    if (!zg_gate_current()) return 0;

    int32_t verdict = zg_license_evaluate(jws, device_key_hash, build, nonce, now_unix);

    pthread_mutex_lock(&gLicenseLock);
    gLicenseVerdict = verdict;
    pthread_mutex_unlock(&gLicenseLock);

    if (verdict != ZGLicenseGranted && verdict != ZGLicenseGrace) return 0;
    return zg_gate_token(ZGGateOpLicense, zg_gate_window());
}

bool zg_gate_check_license(ZGToken token) {
    if (token == 0) return false;
    return zg_gate_check(ZGGateOpLicense, token);
}

int32_t zg_gate_license_verdict(void) {
    pthread_mutex_lock(&gLicenseLock);
    int32_t verdict = gLicenseVerdict;
    pthread_mutex_unlock(&gLicenseLock);
    return verdict;
}


// MARK: - Session access seal
//
// The licence answer has always come from the server: activate and heartbeat
// hand back an opaque session token that only the server can extend. What was
// missing is that nothing in C ever saw that answer. Every call site asked Swift
// `isAuthenticated`, so one patched property returned `true` and the whole paid
// surface opened without a key — the guard kept probing, for nothing.
//
// `zg_access_stamp` is called by the session store immediately after the server
// says yes. It folds the token, the hardware id, the build digest and the expiry
// into a seal keyed with the per-process random key, so the seal cannot be
// precomputed outside this process. `zg_access_open` mints an operation token
// only while that seal is live, unexpired, and — for paid operations — refreshed
// recently; `zg_access_check` re-derives it and compares in constant time.
//
// A caller that patches its own boolean never produces a stamp, so the operation
// token is 0 and the paid path stays shut. A caller that fakes a stamp has to
// reproduce HMAC-SHA256 under a key it cannot compute offline.
//
// Freshness differs by operation on purpose:
//   paid operations (VPN, injection) run right after `authorize()`, which
//   refreshes the seal, so a short window is safe and a stale seal is refused;
//   tools are opened from the UI at arbitrary times, so they accept a live seal
//   for up to an hour, otherwise the app would refuse work for no visible
//   reason between heartbeats.

#define ZG_ACCESS_PAID_FRESH_SECONDS 300
#define ZG_ACCESS_TOOL_FRESH_SECONDS 3600
#define ZG_ACCESS_TOKEN_LIMIT 256
#define ZG_ACCESS_ID_LIMIT 128
#define ZG_ACCESS_WINDOW_SECONDS ZG_GATE_WINDOW_SECONDS

static const uint8_t kAccessTag[8] = { 'a', 'u', 'r', 'a', 'c', 'c', '0', '1' };

static uint8_t gAccessSeal[32];
static bool gAccessValid = false;
static int64_t gAccessExpiry = 0;
static uint64_t gAccessAtMs = 0;
static uint32_t gAccessEpoch = 1;
static pthread_mutex_t gAccessLock = PTHREAD_MUTEX_INITIALIZER;

static void zg_access_write64(uint8_t *out, uint64_t value) {
    for (size_t index = 0; index < 8; index++) {
        out[index] = (uint8_t)(value >> (56 - index * 8));
    }
}

static void zg_access_write32(uint8_t *out, uint32_t value) {
    for (size_t index = 0; index < 4; index++) {
        out[index] = (uint8_t)(value >> (24 - index * 8));
    }
}

static size_t zg_access_append(uint8_t *buffer, size_t offset, size_t capacity,
                               const char *value, size_t limit) {
    if (value == NULL || offset >= capacity) return offset;
    size_t length = strnlen(value, limit);
    if (length > capacity - offset) length = capacity - offset;
    memcpy(buffer + offset, value, length);
    return offset + length;
}

static void zg_access_seal(const char *token, const char *hwid, const char *build,
                           int64_t expiry, uint32_t epoch, uint8_t out[32]) {
    uint8_t material[8 + 8 + 4 + 4 + 1 + ZG_ACCESS_TOKEN_LIMIT + 1 + ZG_ACCESS_ID_LIMIT * 2];
    memcpy(material, kAccessTag, 8);
    size_t offset = 8;
    zg_access_write64(material + offset, (uint64_t)expiry); offset += 8;
    zg_access_write32(material + offset, epoch); offset += 4;
    zg_access_write32(material + offset, zg_guard_seed()); offset += 4;
    offset = zg_access_append(material, offset, sizeof(material), token, ZG_ACCESS_TOKEN_LIMIT);
    // Separators: without them "ab" + "c" and "a" + "bc" seal to the same value.
    if (offset < sizeof(material)) material[offset++] = 0x1f;
    offset = zg_access_append(material, offset, sizeof(material), hwid, ZG_ACCESS_ID_LIMIT);
    if (offset < sizeof(material)) material[offset++] = 0x1f;
    offset = zg_access_append(material, offset, sizeof(material), build, ZG_ACCESS_ID_LIMIT);

    zg_hmac_sha256(gGateKey, sizeof(gGateKey), material, offset, out);
}

static uint64_t zg_access_token(uint32_t op, uint64_t window, uint32_t epoch) {
    uint8_t message[8 + 4 + 8 + 4 + 32];
    memcpy(message, kAccessTag, 8);
    zg_access_write32(message + 8, op);
    zg_access_write64(message + 12, window);
    zg_access_write32(message + 20, epoch);
    memcpy(message + 24, gAccessSeal, 32);

    uint8_t digest[32];
    zg_hmac_sha256(gGateKey, sizeof(gGateKey), message, sizeof(message), digest);

    uint64_t value = 0;
    for (size_t index = 0; index < 8; index++) {
        value = (value << 8) | digest[index];
    }
    return value == 0 ? 1 : value;
}

static uint64_t zg_access_window(void) {
    return zg_gate_now_ms() / (uint64_t)(ZG_ACCESS_WINDOW_SECONDS * 1000);
}

static uint64_t zg_access_fresh_ms(uint32_t op) {
    uint64_t seconds = (op == ZGAccessOpTools) ? ZG_ACCESS_TOOL_FRESH_SECONDS
                                               : ZG_ACCESS_PAID_FRESH_SECONDS;
    return seconds * 1000u;
}

/// Caller must hold gAccessLock.
static bool zg_access_live(uint32_t op, uint64_t now) {
    if (!gAccessValid) return false;
    if (gAccessExpiry <= (int64_t)time(NULL)) return false;
    if (now < gAccessAtMs) return false;
    return now - gAccessAtMs <= zg_access_fresh_ms(op);
}

bool zg_access_stamp(const char *session_token, const char *hwid, const char *build,
                     int64_t expires_unix) {
    if (session_token == NULL || hwid == NULL || build == NULL) return false;
    size_t token_length = strnlen(session_token, ZG_ACCESS_TOKEN_LIMIT);
    if (token_length == 0 || token_length >= ZG_ACCESS_TOKEN_LIMIT) return false;
    if (strnlen(hwid, ZG_ACCESS_ID_LIMIT) == 0) return false;
    if (strnlen(build, ZG_ACCESS_ID_LIMIT) == 0) return false;
    // An expired session never stamps: the seal must never outlive the grant.
    if (expires_unix <= (int64_t)time(NULL)) return false;

    zg_gate_prepare();
    pthread_mutex_lock(&gAccessLock);
    uint32_t epoch = gAccessEpoch++;
    if (gAccessEpoch == 0) gAccessEpoch = 1;
    zg_access_seal(session_token, hwid, build, expires_unix, epoch, gAccessSeal);
    gAccessExpiry = expires_unix;
    gAccessAtMs = zg_gate_now_ms();
    gAccessValid = true;
    pthread_mutex_unlock(&gAccessLock);
    return true;
}

ZGToken zg_access_open(uint32_t op) {
    if (op == 0) return 0;
    // Instrumented process: no paid token is minted while the guard has fired.
#ifndef ZG_ACCESS_HARNESS
    if (!zg_gate_current()) return 0;
#endif
    zg_gate_prepare();

    uint64_t now = zg_gate_now_ms();
    ZGToken token = 0;
    pthread_mutex_lock(&gAccessLock);
    if (zg_access_live(op, now)) {
        token = zg_access_token(op, zg_access_window(), gAccessEpoch - 1);
    }
    pthread_mutex_unlock(&gAccessLock);
    return token;
}

bool zg_access_check(uint32_t op, ZGToken token) {
    if (op == 0 || token == 0) return false;
#ifndef ZG_ACCESS_HARNESS
    if (!zg_gate_current()) return false;
#endif
    zg_gate_prepare();

    uint64_t now = zg_gate_now_ms();
    uint64_t window = zg_access_window();
    uint64_t first = 0;
    uint64_t second = 0;
    bool live = false;

    pthread_mutex_lock(&gAccessLock);
    live = zg_access_live(op, now);
    if (live) {
        uint32_t epoch = gAccessEpoch - 1;
        first = zg_access_token(op, window, epoch);
        second = zg_access_token(op, window > 0 ? window - 1 : 0, epoch);
    }
    pthread_mutex_unlock(&gAccessLock);

    if (!live) return false;

    uint64_t differenceFirst = first ^ token;
    uint64_t differenceSecond = second ^ token;
    uint8_t seenFirst = 0;
    uint8_t seenSecond = 0;
    for (size_t index = 0; index < 8; index++) {
        seenFirst |= (uint8_t)((differenceFirst >> (index * 8)) & 0xff);
        seenSecond |= (uint8_t)((differenceSecond >> (index * 8)) & 0xff);
    }
    return seenFirst == 0 || seenSecond == 0;
}

bool zg_access_allow(uint32_t op) {
    ZGToken token = zg_access_open(op);
    return token != 0 && zg_access_check(op, token);
}

void zg_access_clear(void) {
    pthread_mutex_lock(&gAccessLock);
    memset(gAccessSeal, 0, sizeof(gAccessSeal));
    gAccessValid = false;
    gAccessExpiry = 0;
    gAccessAtMs = 0;
    gAccessEpoch++;
    if (gAccessEpoch == 0) gAccessEpoch = 1;
    pthread_mutex_unlock(&gAccessLock);
}

int32_t zg_access_state(void) {
    pthread_mutex_lock(&gAccessLock);
    bool valid = gAccessValid;
    int64_t expiry = gAccessExpiry;
    pthread_mutex_unlock(&gAccessLock);
    if (!valid) return ZGAccessNone;
    return expiry > (int64_t)time(NULL) ? ZGAccessLive : ZGAccessStale;
}

int64_t zg_access_remaining(void) {
    pthread_mutex_lock(&gAccessLock);
    int64_t expiry = gAccessValid ? gAccessExpiry : 0;
    pthread_mutex_unlock(&gAccessLock);
    int64_t now = (int64_t)time(NULL);
    return expiry > now ? expiry - now : 0;
}

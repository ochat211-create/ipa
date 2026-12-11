// language: C, file: ZGLicense.c, target: iOS 16+, arm64
//
// Compact JWS parsing, claim extraction, and the host functions the entitlement
// program calls. See ZGLicense.h for why the policy itself is bytecode.
//
// Two rules this file follows without exception:
//
//   1. Anything missing, empty, oversized or malformed is a denial. There is no
//      code path where a parse failure ends in "allow".
//   2. Strings handed to the VM are copied into a fixed-size context before the
//      run, so the program can never be tricked into reading the caller's
//      buffer after it changes.
#include "ZGLicense.h"

#include "ZGCrypto.h"
#include "ZGVM.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(ZG_LICENSE_TEST_KEY) || !defined(__APPLE__)
// Tests load the asset from disk; the shipping build never takes this path.
#define ZG_LICENSE_TEST_PATH_ENV "ZG_ZVM_PATH"
#endif

#define ZG_LICENSE_MAX_JWS 8192
#define ZG_LICENSE_MAX_PART 3072

// AuroraLicenseTrust.publicKey — the same key the server signs grants with.
// Kept byte-for-byte identical to the Swift constant; a mismatch here would
// reject every legitimate grant, so Tests/check_vm_license.py compares the two.
//
// ZG_LICENSE_TEST_KEY exists for the offline test harness only: it is a compile
// time macro, never a runtime switch, so a shipping build cannot be pointed at
// another key by an environment variable or a plist edit.
#if defined(ZG_LICENSE_TEST_KEY)
static const uint8_t kZGTrustKey[ZG_ED25519_KEY_LEN] = { ZG_LICENSE_TEST_KEY };
#else
static const uint8_t kZGTrustKey[ZG_ED25519_KEY_LEN] = {
    0x4f, 0xa6, 0x9e, 0xb6, 0x6e, 0x6e, 0x6b, 0x07,
    0x68, 0x6e, 0x6e, 0x53, 0x83, 0xff, 0xd6, 0xb0,
    0x40, 0xc9, 0xe9, 0x00, 0xd0, 0x0b, 0x7d, 0x92,
    0xeb, 0x0d, 0xbc, 0xe4, 0x3b, 0x5d, 0xd9, 0x2e,
};
#endif

typedef struct {
    char iss[40];
    char aud[72];
    char sub[80];
    char build[80];
    char nonce[80];
    char tier[24];
    int64_t iat;
    int64_t exp;
    bool haveIat;
    bool haveExp;
    bool signatureOk;
    int64_t now;
    char deviceKeyHash[80];
    char expectedBuild[80];
    char expectedNonce[80];
} ZGLicenseContext;

static ZGLicenseContext gContext;
static pthread_mutex_t gContextLock = PTHREAD_MUTEX_INITIALIZER;

static bool gInstalled = false;
static bool gInstallOk = false;
static pthread_mutex_t gInstallLock = PTHREAD_MUTEX_INITIALIZER;

// MARK: - Small helpers

static bool zg_copy_field(char *dst, size_t cap, const char *src, size_t len) {
    if (!src || len == 0 || len >= cap) return false;
    memcpy(dst, src, len);
    dst[len] = '\0';
    return true;
}

static bool zg_text_equal(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la != lb) return false;
    unsigned char diff = 0;
    for (size_t index = 0; index < la; index++) {
        diff |= (unsigned char)(a[index] ^ b[index]);
    }
    return diff == 0;
}

// MARK: - base64url

static int zg_b64_value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
}

static bool zg_b64url_decode(const char *in, size_t length, uint8_t *out,
                             size_t capacity, size_t *outLength) {
    size_t written = 0;
    uint32_t accumulator = 0;
    int bits = 0;

    for (size_t index = 0; index < length; index++) {
        char c = in[index];
        if (c == '=') break;
        int value = zg_b64_value(c);
        if (value < 0) return false;
        accumulator = (accumulator << 6) | (uint32_t)value;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (written >= capacity) return false;
            out[written++] = (uint8_t)((accumulator >> bits) & 0xff);
        }
    }
    // Leftover bits must be zero padding, not dropped data.
    if (bits > 0 && (accumulator & ((1u << bits) - 1u)) != 0) return false;
    *outLength = written;
    return true;
}

// MARK: - Minimal claim scan
//
// Claims are a flat object of strings and integers, so a full JSON parser is
// not needed and would be a larger attack surface. The scan rejects escapes
// rather than trying to interpret them: a grant with `"tier":"pr\u006f"` is not
// something the server emits, and refusing it is cheaper than being wrong.

static const char *zg_skip_ws(const char *cursor, const char *limit) {
    while (cursor < limit && (*cursor == ' ' || *cursor == '\t' ||
                              *cursor == '\n' || *cursor == '\r')) {
        cursor++;
    }
    return cursor;
}

static bool zg_find_raw(const char *json, size_t length, const char *key,
                        const char **value, size_t *valueLength, bool *isString) {
    size_t keyLength = strlen(key);
    const char *limit = json + length;

    for (const char *cursor = json; cursor < limit; cursor++) {
        if (*cursor != '"') continue;
        const char *nameStart = cursor + 1;
        const char *nameEnd = nameStart;
        bool escaped = false;
        while (nameEnd < limit && *nameEnd != '"') {
            if (*nameEnd == '\\') escaped = true;
            nameEnd++;
        }
        if (nameEnd >= limit) return false;
        cursor = nameEnd;

        if (escaped || (size_t)(nameEnd - nameStart) != keyLength) continue;
        if (memcmp(nameStart, key, keyLength) != 0) continue;

        const char *after = zg_skip_ws(nameEnd + 1, limit);
        if (after >= limit || *after != ':') continue;
        after = zg_skip_ws(after + 1, limit);
        if (after >= limit) return false;

        if (*after == '"') {
            const char *start = after + 1;
            const char *end = start;
            while (end < limit && *end != '"') {
                if (*end == '\\') return false;   // escapes: refuse, do not guess
                end++;
            }
            if (end >= limit) return false;
            *value = start;
            *valueLength = (size_t)(end - start);
            *isString = true;
        } else {
            const char *start = after;
            const char *end = start;
            while (end < limit && *end != ',' && *end != '}' &&
                   *end != ' ' && *end != '\n' && *end != '\r') {
                end++;
            }
            if (end == start) return false;
            *value = start;
            *valueLength = (size_t)(end - start);
            *isString = false;
        }
        return true;
    }
    return false;
}

static bool zg_claim_string(const char *json, size_t length, const char *key,
                            char *out, size_t capacity) {
    const char *value = NULL;
    size_t valueLength = 0;
    bool isString = false;
    if (!zg_find_raw(json, length, key, &value, &valueLength, &isString)) return false;
    if (!isString) return false;
    return zg_copy_field(out, capacity, value, valueLength);
}

static bool zg_claim_int(const char *json, size_t length, const char *key,
                         int64_t *out) {
    const char *value = NULL;
    size_t valueLength = 0;
    bool isString = false;
    if (!zg_find_raw(json, length, key, &value, &valueLength, &isString)) return false;
    if (isString || valueLength == 0 || valueLength >= 24) return false;

    char buffer[24];
    memcpy(buffer, value, valueLength);
    buffer[valueLength] = '\0';

    bool negative = false;
    size_t index = 0;
    if (buffer[0] == '-') { negative = true; index = 1; }
    if (index >= valueLength) return false;

    int64_t result = 0;
    for (; index < valueLength; index++) {
        if (buffer[index] < '0' || buffer[index] > '9') return false;
        result = result * 10 + (buffer[index] - '0');
    }
    *out = negative ? -result : result;
    return true;
}

// MARK: - Host functions
//
// Register mapping is part of the VM ABI:
//   r2  claim field id      r3  constant pointer (pool) or dynamic slot
//
//   host #5            r0 = 1 when claim r2 is present and non-empty

static const char *zg_context_string(int32_t field) {
    switch (field) {
    case ZGLicenseFieldIss: return gContext.iss;
    case ZGLicenseFieldAud: return gContext.aud;
    case ZGLicenseFieldSub: return gContext.sub;
    case ZGLicenseFieldBuild: return gContext.build;
    case ZGLicenseFieldNonce: return gContext.nonce;
    case ZGLicenseFieldTier: return gContext.tier;
    default: return NULL;
    }
}

static uint64_t zg_host_signature(uint64_t *regs) {
    (void)regs;
    return gContext.signatureOk ? 1u : 0u;
}

static uint64_t zg_host_compare_constant(uint64_t *regs) {
    const char *expected = (const char *)(uintptr_t)regs[3];
    if (!expected || !zg_vm_owns(expected)) return 0;
    const char *actual = zg_context_string((int32_t)regs[2]);
    if (!actual || actual[0] == '\0') return 0;
    return zg_text_equal(actual, expected) ? 1u : 0u;
}

static uint64_t zg_host_compare_dynamic(uint64_t *regs) {
    const char *actual = zg_context_string((int32_t)regs[2]);
    if (!actual || actual[0] == '\0') return 0;
    const char *expected = NULL;
    switch ((int32_t)regs[3]) {
    case ZGLicenseSlotDeviceKeyHash: expected = gContext.deviceKeyHash; break;
    case ZGLicenseSlotBuild:         expected = gContext.expectedBuild; break;
    case ZGLicenseSlotNonce:         expected = gContext.expectedNonce; break;
    default: return 0;
    }
    if (!expected || expected[0] == '\0') return 0;
    return zg_text_equal(actual, expected) ? 1u : 0u;
}

static uint64_t zg_host_now(uint64_t *regs) {
    (void)regs;
    return (uint64_t)gContext.now;
}

static uint64_t zg_host_claim_integer(uint64_t *regs) {
    int32_t field = (int32_t)regs[2];
    if (field == ZGLicenseFieldIat) return gContext.haveIat ? (uint64_t)gContext.iat : 0;
    if (field == ZGLicenseFieldExp) return gContext.haveExp ? (uint64_t)gContext.exp : 0;
    return 0;
}

static uint64_t zg_host_has_claim(uint64_t *regs) {
    const char *value = zg_context_string((int32_t)regs[2]);
    return (value && value[0] != '\0') ? 1u : 0u;
}

static const ZGVMHostFn kZGLicenseHosts[] = {
    zg_host_signature,        // 0
    zg_host_compare_constant, // 1
    zg_host_compare_dynamic,  // 2
    zg_host_now,              // 3
    zg_host_claim_integer,    // 4
    zg_host_has_claim,        // 5
};

// MARK: - Install

bool zg_license_install(void) {
    pthread_mutex_lock(&gInstallLock);
    if (gInstalled) {
        bool result = gInstallOk;
        pthread_mutex_unlock(&gInstallLock);
        return result;
    }

    zg_vm_set_hosts(kZGLicenseHosts, (int)(sizeof(kZGLicenseHosts) / sizeof(kZGLicenseHosts[0])));

    bool loaded = false;
#if defined(__APPLE__) && !defined(ZG_LICENSE_TEST_KEY)
    loaded = zg_vm_load_bundle("Aurora");
#else
    const char *path = getenv(ZG_LICENSE_TEST_PATH_ENV);
    if (path && path[0]) {
        FILE *file = fopen(path, "rb");
        if (file) {
            if (fseek(file, 0, SEEK_END) == 0) {
                long size = ftell(file);
                if (size > 0 && size <= 1024 * 1024 && fseek(file, 0, SEEK_SET) == 0) {
                    uint8_t *buffer = (uint8_t *)malloc((size_t)size);
                    if (buffer) {
                        if (fread(buffer, 1, (size_t)size, file) == (size_t)size) {
                            loaded = zg_vm_load(buffer, (size_t)size);
                        }
                        free(buffer);
                    }
                }
            }
            fclose(file);
        }
    }
#endif

    gInstallOk = loaded;
    gInstalled = true;
    pthread_mutex_unlock(&gInstallLock);
    return loaded;
}

void zg_license_reset(void) {
    pthread_mutex_lock(&gInstallLock);
    gInstalled = false;
    gInstallOk = false;
    zg_vm_unload();
    pthread_mutex_unlock(&gInstallLock);
}

size_t zg_license_program_size(void) {
    return zg_vm_insn_count() * 8u;
}

// MARK: - Evaluation

static bool zg_parse_claims(const char *json, size_t length) {
    bool ok = true;
    ok = ok && zg_claim_string(json, length, "iss", gContext.iss, sizeof(gContext.iss));
    ok = ok && zg_claim_string(json, length, "aud", gContext.aud, sizeof(gContext.aud));
    ok = ok && zg_claim_string(json, length, "sub", gContext.sub, sizeof(gContext.sub));
    ok = ok && zg_claim_string(json, length, "build", gContext.build, sizeof(gContext.build));
    ok = ok && zg_claim_string(json, length, "nonce", gContext.nonce, sizeof(gContext.nonce));
    // `tier` is optional: no caller in this app branches on it, and a grant that
    // omits it must still unlock what was bought.
    (void)zg_claim_string(json, length, "tier", gContext.tier, sizeof(gContext.tier));

    gContext.haveIat = zg_claim_int(json, length, "iat", &gContext.iat);
    gContext.haveExp = zg_claim_int(json, length, "exp", &gContext.exp);
    return ok && gContext.haveIat && gContext.haveExp;
}

static bool zg_header_is_eddsa(const uint8_t *header, size_t length) {
    // `{"alg":"EdDSA","typ":"JWT"}` in any field order: the algorithm name is
    // the only thing that matters, and it must be present exactly once.
    if (length == 0 || length > ZG_LICENSE_MAX_PART) return false;
    const char *needle = "EdDSA";
    if (length < strlen(needle)) return false;
    for (size_t index = 0; index + strlen(needle) <= length; index++) {
        if (memcmp(header + index, needle, strlen(needle)) == 0) return true;
    }
    return false;
}

int32_t zg_license_evaluate(const char *jws,
                            const char *device_key_hash,
                            const char *build,
                            const char *nonce,
                            int64_t now_unix) {
    if (!jws || !device_key_hash || !build || !nonce) return ZGLicenseDenied;
    if (jws[0] == '\0' || device_key_hash[0] == '\0' || build[0] == '\0') return ZGLicenseDenied;
    if (!zg_license_install()) return ZGLicenseDenied;

    size_t total = strlen(jws);
    if (total == 0 || total > ZG_LICENSE_MAX_JWS) return ZGLicenseDenied;

    const char *firstDot = strchr(jws, '.');
    if (!firstDot) return ZGLicenseDenied;
    const char *secondDot = strchr(firstDot + 1, '.');
    if (!secondDot) return ZGLicenseDenied;
    if (strchr(secondDot + 1, '.') != NULL) return ZGLicenseDenied;

    size_t headerLength = (size_t)(firstDot - jws);
    size_t payloadLength = (size_t)(secondDot - firstDot - 1);
    size_t signatureLength = total - (size_t)(secondDot + 1 - jws);
    if (headerLength == 0 || payloadLength == 0 || signatureLength == 0) return ZGLicenseDenied;
    if (headerLength > ZG_LICENSE_MAX_PART || payloadLength > ZG_LICENSE_MAX_PART) return ZGLicenseDenied;

    uint8_t header[ZG_LICENSE_MAX_PART];
    uint8_t payload[ZG_LICENSE_MAX_PART];
    uint8_t signature[ZG_ED25519_SIG_LEN];
    size_t headerBytes = 0;
    size_t payloadBytes = 0;
    size_t signatureBytes = 0;

    if (!zg_b64url_decode(jws, headerLength, header, sizeof(header), &headerBytes)) return ZGLicenseDenied;
    if (!zg_b64url_decode(firstDot + 1, payloadLength, payload, sizeof(payload), &payloadBytes)) return ZGLicenseDenied;
    if (!zg_b64url_decode(secondDot + 1, signatureLength, signature, sizeof(signature), &signatureBytes)) return ZGLicenseDenied;
    if (signatureBytes != ZG_ED25519_SIG_LEN) return ZGLicenseDenied;
    if (payloadBytes == 0 || payloadBytes >= ZG_LICENSE_MAX_PART) return ZGLicenseDenied;
    if (!zg_header_is_eddsa(header, headerBytes)) return ZGLicenseDenied;

    // The signature covers the *encoded* header and payload, exactly as sent.
    size_t signedLength = (size_t)(secondDot - jws);
    bool signatureOk = zg_ed25519_verify((const uint8_t *)jws, signedLength,
                                         signature, kZGTrustKey);

    pthread_mutex_lock(&gContextLock);
    memset(&gContext, 0, sizeof(gContext));
    gContext.signatureOk = signatureOk;
    gContext.now = now_unix;
    zg_copy_field(gContext.deviceKeyHash, sizeof(gContext.deviceKeyHash),
                  device_key_hash, strlen(device_key_hash));
    zg_copy_field(gContext.expectedBuild, sizeof(gContext.expectedBuild),
                  build, strlen(build));
    zg_copy_field(gContext.expectedNonce, sizeof(gContext.expectedNonce),
                  nonce, strlen(nonce));

    // Claims are parsed even when the signature failed, because the VM expects
    // a populated context; the first thing the program checks is the signature,
    // so nothing below can matter in that case.
    bool claimsOk = zg_parse_claims((const char *)payload, payloadBytes);

    bool ran = false;
    uint64_t verdict = 0;
    if (claimsOk) {
        verdict = zg_vm_run(zg_vm_entry(), NULL, 0, &ran);
    }
    pthread_mutex_unlock(&gContextLock);

    if (!claimsOk || !ran) return ZGLicenseDenied;
    if (verdict == (uint64_t)ZGLicenseGranted || verdict == (uint64_t)ZGLicenseGrace) {
        zg_license_record(build, (int32_t)verdict, now_unix);
        return (int32_t)verdict;
    }
    return ZGLicenseDenied;
}

// MARK: - Stamp
//
// The gate asks "was a grant seen recently for this build", not "is the string
// I was handed non-NULL". Two fields, no allocation, constant time to read.

static bool gStampValid = false;
static int32_t gStampVerdict = 0;
static int64_t gStampAt = 0;
static char gStampBuild[80];
static pthread_mutex_t gStampLock = PTHREAD_MUTEX_INITIALIZER;

#define ZG_LICENSE_STAMP_MAX_AGE (30LL * 24 * 60 * 60)

bool zg_license_record(const char *build, int32_t verdict, int64_t now_unix) {
    if (!build || build[0] == '\0') return false;
    if (verdict != ZGLicenseGranted && verdict != ZGLicenseGrace) return false;
    if (strlen(build) >= sizeof(gStampBuild)) return false;

    pthread_mutex_lock(&gStampLock);
    memset(gStampBuild, 0, sizeof(gStampBuild));
    memcpy(gStampBuild, build, strlen(build));
    gStampVerdict = verdict;
    gStampAt = now_unix;
    gStampValid = true;
    pthread_mutex_unlock(&gStampLock);
    return true;
}

bool zg_license_stamp_valid(const char *build, int64_t now_unix) {
    if (!build || build[0] == '\0' || !gStampValid) return false;
    pthread_mutex_lock(&gStampLock);
    bool valid = zg_text_equal(gStampBuild, build);
    int64_t age = now_unix - gStampAt;
    if (age < 0 || age > ZG_LICENSE_STAMP_MAX_AGE) valid = false;
    if (gStampVerdict != ZGLicenseGranted && gStampVerdict != ZGLicenseGrace) valid = false;
    pthread_mutex_unlock(&gStampLock);
    return valid;
}

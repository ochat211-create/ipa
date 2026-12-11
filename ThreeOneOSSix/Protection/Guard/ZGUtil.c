// language: C, file: ZGUtil.c, target: iOS 16+, arm64
//
// Self-contained helpers for the guard: SHA-256, HMAC, the encrypted marker
// table and the JSON/time plumbing the evidence writer needs. No Apple
// framework is used here on purpose, so this file also compiles on the host and
// the digest can be checked against known vectors outside Xcode.
#include "ZGInternal.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

// MARK: - Sealed marker table
//
// `python3 tools/seal_markers.py --verify` (see docs/binary-protection.md)
// regenerates these bytes from the plaintext list. The key is a rolling XOR with
// the byte index, which is not cryptography: it is there so that `strings` and a
// decompiler's literal pane show nothing a human can grep for. Anything that
// needs real secrecy goes through the per-build seal in ZGEvidence.c instead.
static const uint8_t kSealedMarkers[] = {
    0x3c, 0x13, 0x01, 0x0b, 0x17, 0x7d, 0xe3, 0xea, 0xf6, 0xfe, 0xc5, 0xd3,
    0xae, 0xd2, 0xc9, 0xae, 0xe7, 0xbb, 0xab, 0xf2, 0x8a, 0x82, 0x9b, 0x8b,
    0x02, 0x6e, 0x7d, 0x76, 0x77, 0x4b, 0x2c, 0x54, 0x5e, 0x23, 0x3d, 0x3c,
    0x56, 0x2d, 0x0b, 0x04, 0x1e, 0x54, 0xf3, 0xf7, 0xef, 0xe2, 0xf2, 0xc6,
    0xd8, 0xb1, 0xd4, 0xd6, 0xa8, 0xa7, 0xb1, 0xb8, 0x96, 0x86, 0x82, 0xf7,
    0x8d, 0x70, 0x6e, 0x60, 0x6e, 0x53, 0x49, 0x5b, 0x53, 0x3d, 0x37, 0x3e,
    0x30, 0x2a, 0x14, 0x0e, 0x1a, 0x00, 0x08, 0xe6, 0x8a, 0xfd, 0xf1, 0xfd,
    0xce, 0xc2, 0xdb, 0xd0, 0xa7, 0xbb, 0xd0, 0xb2, 0xb2, 0x89, 0x89, 0x98,
    0x93, 0x75, 0x08, 0x6c, 0x6f, 0x7e, 0x56, 0x42, 0x42, 0x4d, 0x40, 0x21,
    0x3c, 0x3c, 0x38, 0x02, 0x35, 0x10, 0x1f, 0x1a, 0xe8, 0xf9, 0xcb, 0xf6,
    0xc3, 0xc0, 0xde, 0xb7, 0xf8, 0x97, 0x85, 0x97, 0x9b, 0xe1, 0xae, 0xbd,
    0xbf, 0xb9, 0x45, 0x54, 0x41, 0x5c, 0x72, 0x71, 0x6b, 0x67, 0x3c, 0x07,
    0x13, 0x1d, 0x1c, 0x00, 0x2f, 0x23, 0x27, 0x3e, 0xd0, 0xdd, 0xcf, 0xdb,
    0xd7, 0xe7, 0xfe, 0xf2, 0xe8, 0x88, 0x8d, 0x9c, 0xd6, 0x99, 0xbd, 0xa7,
    0xb6, 0xa6, 0x4c, 0x4e, 0x4c, 0x47, 0x5d, 0x71, 0x73, 0x6e, 0x68, 0x7e,
    0x12, 0x05, 0x54, 0x1f, 0x3b, 0x25, 0x34, 0x28, 0x38, 0xd7, 0xcd, 0xde,
    0xdf, 0xf6, 0xe7, 0xfd, 0xfd, 0xe2, 0x94, 0x8a, 0x86, 0x91, 0xe0, 0xaf,
    0xba, 0xa1, 0xac, 0x53, 0x78, 0x7e, 0x60, 0x66, 0x26, 0x65, 0x60, 0x6f,
    0x12, 0x1a, 0x00, 0x25, 0x31, 0x1d, 0x15, 0x73, 0x25, 0xde, 0xdb, 0xcc,
    0xd9, 0xcd, 0xe1, 0xef, 0xed, 0xe6, 0xc0, 0x8a, 0xa1, 0xb7, 0xb5, 0x8f,
    0x8f, 0xa2, 0x8d, 0x9d, 0x75, 0x79, 0x66, 0x7a, 0x56, 0x4c, 0x30, 0x63,
    0x49, 0x20, 0x2d, 0x38, 0x13, 0x0f, 0x02, 0x0a, 0x15, 0x09, 0x84, 0xa4,
    0xe4, 0xf8, 0xd2, 0x88, 0xc4, 0xd7, 0xbc,
};

// The table is a run of NUL-terminated words, so it needs exactly the same
// number of bytes as the sealed array: the last byte is the trailing NUL.
static char gMarkers[sizeof(kSealedMarkers)];
static bool gMarkersReady = false;

static void zg_markers_init(void) {
    if (gMarkersReady) return;
    for (size_t index = 0; index < sizeof(kSealedMarkers); index++) {
        gMarkers[index] = (char)(kSealedMarkers[index] ^ (uint8_t)((0x5A + index * 7) & 0xff));
    }
    // A truncated or resealed-but-mismatched blob would leave the buffer without
    // a terminator; force one so the walk below cannot run past the end.
    gMarkers[sizeof(gMarkers) - 1] = '\0';
    gMarkersReady = true;
}

const char *zg_str(ZGStringID id) {
    zg_markers_init();
    const char *cursor = gMarkers;
    const char *limit = gMarkers + sizeof(gMarkers);
    for (size_t index = 0; index < (size_t)id; index++) {
        size_t length = strnlen(cursor, (size_t)(limit - cursor));
        if (cursor + length >= limit) return "";
        cursor += length + 1;
    }
    return cursor < limit ? cursor : "";
}

// MARK: - SHA-256

static const uint32_t kSHA256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static uint32_t zg_rotr(uint32_t value, uint32_t count) {
    return (value >> count) | (value << (32 - count));
}

static void zg_sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int index = 0; index < 16; index++) {
        w[index] = ((uint32_t)block[index * 4] << 24) |
                   ((uint32_t)block[index * 4 + 1] << 16) |
                   ((uint32_t)block[index * 4 + 2] << 8) |
                   ((uint32_t)block[index * 4 + 3]);
    }
    for (int index = 16; index < 64; index++) {
        uint32_t s0 = zg_rotr(w[index - 15], 7) ^ zg_rotr(w[index - 15], 18) ^ (w[index - 15] >> 3);
        uint32_t s1 = zg_rotr(w[index - 2], 17) ^ zg_rotr(w[index - 2], 19) ^ (w[index - 2] >> 10);
        w[index] = w[index - 16] + s0 + w[index - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int index = 0; index < 64; index++) {
        uint32_t s1 = zg_rotr(e, 6) ^ zg_rotr(e, 11) ^ zg_rotr(e, 25);
        uint32_t choose = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + choose + kSHA256K[index] + w[index];
        uint32_t s0 = zg_rotr(a, 2) ^ zg_rotr(a, 13) ^ zg_rotr(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + majority;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void zg_sha256_init(zg_sha256_ctx *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->length = 0;
    ctx->used = 0;
}

void zg_sha256_update(zg_sha256_ctx *ctx, const void *bytes, size_t length) {
    const uint8_t *input = (const uint8_t *)bytes;
    ctx->length += (uint64_t)length;

    if (ctx->used > 0) {
        size_t room = sizeof(ctx->block) - ctx->used;
        size_t take = length < room ? length : room;
        memcpy(ctx->block + ctx->used, input, take);
        ctx->used += take;
        input += take;
        length -= take;
        if (ctx->used == sizeof(ctx->block)) {
            zg_sha256_compress(ctx->state, ctx->block);
            ctx->used = 0;
        }
    }
    while (length >= 64) {
        zg_sha256_compress(ctx->state, input);
        input += 64;
        length -= 64;
    }
    if (length > 0) {
        memcpy(ctx->block, input, length);
        ctx->used = length;
    }
}

void zg_sha256_finish(zg_sha256_ctx *ctx, uint8_t out[32]) {
    uint64_t bitLength = ctx->length * 8;

    uint8_t pad = 0x80;
    zg_sha256_update(ctx, &pad, 1);
    uint8_t zero = 0x00;
    while (ctx->used != 56) zg_sha256_update(ctx, &zero, 1);

    uint8_t lengthBytes[8];
    for (int index = 0; index < 8; index++) {
        lengthBytes[index] = (uint8_t)(bitLength >> (56 - index * 8));
    }
    // Written straight into the block: update() would count these eight bytes
    // in ctx->length, which no longer matters because nothing else is hashed.
    memcpy(ctx->block + ctx->used, lengthBytes, 8);
    zg_sha256_compress(ctx->state, ctx->block);
    ctx->used = 0;

    for (int index = 0; index < 8; index++) {
        out[index * 4] = (uint8_t)(ctx->state[index] >> 24);
        out[index * 4 + 1] = (uint8_t)(ctx->state[index] >> 16);
        out[index * 4 + 2] = (uint8_t)(ctx->state[index] >> 8);
        out[index * 4 + 3] = (uint8_t)(ctx->state[index]);
    }
}

void zg_sha256(const void *bytes, size_t length, uint8_t out[32]) {
    zg_sha256_ctx ctx;
    zg_sha256_init(&ctx);
    zg_sha256_update(&ctx, bytes, length);
    zg_sha256_finish(&ctx, out);
}

void zg_hmac_sha256(const void *key, size_t keyLength,
                    const void *message, size_t messageLength,
                    uint8_t out[32]) {
    uint8_t normalised[64];
    memset(normalised, 0, sizeof(normalised));

    if (keyLength > sizeof(normalised)) {
        zg_sha256(key, keyLength, normalised);
    } else if (keyLength > 0 && key != NULL) {
        memcpy(normalised, key, keyLength);
    }

    uint8_t inner[64];
    uint8_t outer[64];
    for (size_t index = 0; index < sizeof(normalised); index++) {
        inner[index] = (uint8_t)(normalised[index] ^ 0x36);
        outer[index] = (uint8_t)(normalised[index] ^ 0x5c);
    }

    uint8_t innerDigest[32];
    zg_sha256_ctx ctx;
    zg_sha256_init(&ctx);
    zg_sha256_update(&ctx, inner, sizeof(inner));
    zg_sha256_update(&ctx, message, messageLength);
    zg_sha256_finish(&ctx, innerDigest);

    zg_sha256_init(&ctx);
    zg_sha256_update(&ctx, outer, sizeof(outer));
    zg_sha256_update(&ctx, innerDigest, sizeof(innerDigest));
    zg_sha256_finish(&ctx, out);
}

void zg_hex(const uint8_t *bytes, size_t length, char *out, size_t capacity) {
    static const char digits[] = "0123456789abcdef";
    if (capacity == 0) return;
    size_t written = 0;
    for (size_t index = 0; index < length && written + 2 < capacity; index++) {
        out[written++] = digits[(bytes[index] >> 4) & 0x0f];
        out[written++] = digits[bytes[index] & 0x0f];
    }
    out[written] = '\0';
}

// MARK: - Helpers

bool zg_contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle) return false;
    size_t needleLength = strlen(needle);
    if (needleLength == 0) return false;
    for (const char *cursor = haystack; *cursor; cursor++) {
        size_t matched = 0;
        while (matched < needleLength && cursor[matched] &&
               tolower((unsigned char)cursor[matched]) == tolower((unsigned char)needle[matched])) {
            matched++;
        }
        if (matched == needleLength) return true;
    }
    return false;
}

size_t zg_json_escape(const char *text, char *out, size_t capacity) {
    if (!out || capacity == 0) return 0;
    out[0] = '\0';
    if (!text) return 0;
    size_t written = 0;
    for (const char *cursor = text; *cursor; cursor++) {
        unsigned char value = (unsigned char)*cursor;
        const char *replacement = NULL;
        char buffer[8];
        if (value == '"') replacement = "\\\"";
        else if (value == '\\') replacement = "\\\\";
        else if (value == '\n') replacement = "\\n";
        else if (value == '\r') replacement = "\\r";
        else if (value == '\t') replacement = "\\t";
        else if (value < 0x20) {
            snprintf(buffer, sizeof(buffer), "\\u%04x", value);
            replacement = buffer;
        }
        if (replacement) {
            size_t length = strlen(replacement);
            if (written + length + 1 >= capacity) break;
            memcpy(out + written, replacement, length);
            written += length;
        } else {
            if (written + 2 >= capacity) break;
            out[written++] = (char)value;
        }
    }
    out[written] = '\0';
    return written;
}

void zg_now_iso8601(char *out, size_t capacity) {
    if (!out || capacity < 21) return;
    time_t now = time(NULL);
    struct tm broken;
    memset(&broken, 0, sizeof(broken));
    if (gmtime_r(&now, &broken) == NULL) {
        snprintf(out, capacity, "1970-01-01T00:00:00Z");
        return;
    }
    strftime(out, capacity, "%Y-%m-%dT%H:%M:%SZ", &broken);
}

uint64_t zg_uptime_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)(now.tv_nsec / 1000000);
}

uint32_t zg_fnv1a(const void *bytes, size_t length, uint32_t seed) {
    const uint8_t *input = (const uint8_t *)bytes;
    uint32_t hash = seed ? seed : 2166136261u;
    for (size_t index = 0; index < length; index++) {
        hash ^= input[index];
        hash *= 16777619u;
    }
    return hash;
}

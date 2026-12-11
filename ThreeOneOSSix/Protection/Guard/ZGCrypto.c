// language: C, file: ZGCrypto.c, target: iOS 16+, arm64
//
// SHA-512 + Ed25519 verify. No allocation, no framework, no errno.
// See ZGCrypto.h for why this is C and not CryptoKit.
#include "ZGCrypto.h"

#include <string.h>

// MARK: - SHA-512

static const uint64_t kK512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

static uint64_t rotr64(uint64_t x, unsigned n) { return (x >> n) | (x << (64 - n)); }

static void sha512_block(uint64_t state[8], const uint8_t block[128]) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint64_t)block[i * 8 + 0] << 56) | ((uint64_t)block[i * 8 + 1] << 48) |
               ((uint64_t)block[i * 8 + 2] << 40) | ((uint64_t)block[i * 8 + 3] << 32) |
               ((uint64_t)block[i * 8 + 4] << 24) | ((uint64_t)block[i * 8 + 5] << 16) |
               ((uint64_t)block[i * 8 + 6] << 8)  | ((uint64_t)block[i * 8 + 7]);
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint64_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 80; i++) {
        uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + kK512[i] + w[i];
        uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void zg_sha512_init(ZGSHA512 *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->state[0] = 0x6a09e667f3bcc908ULL;
    ctx->state[1] = 0xbb67ae8584caa73bULL;
    ctx->state[2] = 0x3c6ef372fe94f82bULL;
    ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->state[4] = 0x510e527fade682d1ULL;
    ctx->state[5] = 0x9b05688c2b3e6c1fULL;
    ctx->state[6] = 0x1f83d9abfb41bd6bULL;
    ctx->state[7] = 0x5be0cd19137e2179ULL;
}

void zg_sha512_update(ZGSHA512 *ctx, const void *data, size_t length) {
    const uint8_t *bytes = (const uint8_t *)data;
    ctx->bitlen[0] += (uint64_t)length << 3;
    if (ctx->bitlen[0] < ((uint64_t)length << 3)) ctx->bitlen[1]++;
    ctx->bitlen[1] += (uint64_t)length >> 61;

    while (length > 0) {
        size_t room = 128 - ctx->used;
        size_t take = length < room ? length : room;
        memcpy(ctx->block + ctx->used, bytes, take);
        ctx->used += take;
        bytes += take;
        length -= take;
        if (ctx->used == 128) {
            sha512_block(ctx->state, ctx->block);
            ctx->used = 0;
        }
    }
}

void zg_sha512_final(ZGSHA512 *ctx, uint8_t out[ZG_SHA512_LEN]) {
    uint64_t bitlen_lo = ctx->bitlen[0];
    uint64_t bitlen_hi = ctx->bitlen[1];

    uint8_t pad[256];
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    size_t padlen = (ctx->used < 112) ? (112 - ctx->used) : (240 - ctx->used);
    zg_sha512_update(ctx, pad, padlen);

    uint8_t length[16];
    for (int i = 0; i < 8; i++) {
        length[i] = (uint8_t)(bitlen_hi >> (56 - i * 8));
        length[8 + i] = (uint8_t)(bitlen_lo >> (56 - i * 8));
    }
    zg_sha512_update(ctx, length, 16);

    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 8; j++) {
            out[i * 8 + j] = (uint8_t)(ctx->state[i] >> (56 - j * 8));
        }
    }
}

void zg_sha512(const void *data, size_t length, uint8_t out[ZG_SHA512_LEN]) {
    ZGSHA512 ctx;
    zg_sha512_init(&ctx);
    zg_sha512_update(&ctx, data, length);
    zg_sha512_final(&ctx, out);
}

// MARK: - Field arithmetic: Z / (2^255 - 19), five 51-bit limbs

typedef struct { uint64_t v[5]; } fe51;

#define FE_MASK51 0x7ffffffffffffULL

static const fe51 FE_ZERO = {{0, 0, 0, 0, 0}};
static const fe51 FE_ONE  = {{1, 0, 0, 0, 0}};

// d = -121665/121666 mod p
static const fe51 FE_D = {{
    929955233495203ULL, 466365720129213ULL, 1662059464998953ULL,
    2033849074728123ULL, 1442794654840575ULL,
}};
// 2*d mod p, fully carried. The addition formula multiplies by this directly,
// so the limbs must be canonical: a non-carried value (limb >= 2^51) does not
// overflow silently, it produces a different field element and every point
// operation after the first doubling lands off the curve.
static const fe51 FE_D2 = {{
    1859910466990425ULL, 932731440258426ULL, 1072319116312658ULL,
    1815898335770999ULL, 633789495995903ULL,
}};
// sqrt(-1)
static const fe51 FE_SQRTM1 = {{
    1718705420411056ULL, 234908883556509ULL, 2233514472574048ULL,
    2117202627021982ULL, 765476049583133ULL,
}};

// Standard base point, compressed form (y = 4/5, sign bit clear).
static const uint8_t BASE_POINT_BYTES[32] = {
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
};

// Group order L = 2^252 + 27742317777372353535851937790883648493, little endian.
static const uint8_t GROUP_ORDER[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
};

static uint64_t load64le(const uint8_t *p) {
    uint64_t value = 0;
    for (int i = 7; i >= 0; i--) value = (value << 8) | p[i];
    return value;
}

static void fe_carry(fe51 *h) {
    uint64_t c;
    c = h->v[0] >> 51; h->v[1] += c; h->v[0] &= FE_MASK51;
    c = h->v[1] >> 51; h->v[2] += c; h->v[1] &= FE_MASK51;
    c = h->v[2] >> 51; h->v[3] += c; h->v[2] &= FE_MASK51;
    c = h->v[3] >> 51; h->v[4] += c; h->v[3] &= FE_MASK51;
    c = h->v[4] >> 51; h->v[0] += c * 19; h->v[4] &= FE_MASK51;
    c = h->v[0] >> 51; h->v[1] += c; h->v[0] &= FE_MASK51;
}

static void fe_frombytes(fe51 *h, const uint8_t s[32]) {
    h->v[0] = load64le(s + 0) & FE_MASK51;
    h->v[1] = (load64le(s + 6) >> 3) & FE_MASK51;
    h->v[2] = (load64le(s + 12) >> 6) & FE_MASK51;
    h->v[3] = (load64le(s + 19) >> 1) & FE_MASK51;
    h->v[4] = (load64le(s + 24) >> 12) & FE_MASK51;
}

static void fe_tobytes(uint8_t s[32], const fe51 *in) {
    fe51 h = *in;
    fe_carry(&h);
    // canonical reduce: subtract p when the value is >= p
    uint64_t q = (h.v[0] + 19) >> 51;
    q = (h.v[1] + q) >> 51;
    q = (h.v[2] + q) >> 51;
    q = (h.v[3] + q) >> 51;
    q = (h.v[4] + q) >> 51;
    // value + 19q, with q in {0,1}. If q is 1 the sum crossed 2^255, and the
    // bit that falls off the top *is* the subtraction of p: 19q added p's
    // complement, 2^255 carried out. Folding that carry back into limb 0 (as
    // fe_carry does) would add 19 a second time and turn 1 into 20, so the
    // carry out of the top limb is discarded here, not folded.
    h.v[0] += 19 * q;
    uint64_t c;
    c = h.v[0] >> 51; h.v[0] &= FE_MASK51; h.v[1] += c;
    c = h.v[1] >> 51; h.v[1] &= FE_MASK51; h.v[2] += c;
    c = h.v[2] >> 51; h.v[2] &= FE_MASK51; h.v[3] += c;
    c = h.v[3] >> 51; h.v[3] &= FE_MASK51; h.v[4] += c;
    h.v[4] &= FE_MASK51;

    uint64_t limbs[4];
    limbs[0] = h.v[0] | (h.v[1] << 51);
    limbs[1] = (h.v[1] >> 13) | (h.v[2] << 38);
    limbs[2] = (h.v[2] >> 26) | (h.v[3] << 25);
    limbs[3] = (h.v[3] >> 39) | (h.v[4] << 12);
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 8; j++) s[i * 8 + j] = (uint8_t)(limbs[i] >> (j * 8));
    }
}

static void fe_add(fe51 *h, const fe51 *f, const fe51 *g) {
    for (int i = 0; i < 5; i++) h->v[i] = f->v[i] + g->v[i];
    fe_carry(h);
}

// h = f - g, offset by 2p so every limb stays positive.
static void fe_sub(fe51 *h, const fe51 *f, const fe51 *g) {
    h->v[0] = f->v[0] + 0xfffffffffffdaULL - g->v[0];
    h->v[1] = f->v[1] + 0xffffffffffffeULL - g->v[1];
    h->v[2] = f->v[2] + 0xffffffffffffeULL - g->v[2];
    h->v[3] = f->v[3] + 0xffffffffffffeULL - g->v[3];
    h->v[4] = f->v[4] + 0xffffffffffffeULL - g->v[4];
    fe_carry(h);
}

static void fe_neg(fe51 *h, const fe51 *f) { fe_sub(h, &FE_ZERO, f); }

static void fe_mul(fe51 *h, const fe51 *f, const fe51 *g) {
    __int128 t[5];
    uint64_t f0 = f->v[0], f1 = f->v[1], f2 = f->v[2], f3 = f->v[3], f4 = f->v[4];
    uint64_t g0 = g->v[0], g1 = g->v[1], g2 = g->v[2], g3 = g->v[3], g4 = g->v[4];
    uint64_t g1_19 = 19 * g1, g2_19 = 19 * g2, g3_19 = 19 * g3, g4_19 = 19 * g4;

    t[0] = (__int128)f0 * g0 + (__int128)f1 * g4_19 + (__int128)f2 * g3_19
         + (__int128)f3 * g2_19 + (__int128)f4 * g1_19;
    t[1] = (__int128)f0 * g1 + (__int128)f1 * g0 + (__int128)f2 * g4_19
         + (__int128)f3 * g3_19 + (__int128)f4 * g2_19;
    t[2] = (__int128)f0 * g2 + (__int128)f1 * g1 + (__int128)f2 * g0
         + (__int128)f3 * g4_19 + (__int128)f4 * g3_19;
    t[3] = (__int128)f0 * g3 + (__int128)f1 * g2 + (__int128)f2 * g1
         + (__int128)f3 * g0 + (__int128)f4 * g4_19;
    t[4] = (__int128)f0 * g4 + (__int128)f1 * g3 + (__int128)f2 * g2
         + (__int128)f3 * g1 + (__int128)f4 * g0;

    uint64_t c;
    c = (uint64_t)(t[0] >> 51); t[1] += c; t[0] &= FE_MASK51;
    c = (uint64_t)(t[1] >> 51); t[2] += c; t[1] &= FE_MASK51;
    c = (uint64_t)(t[2] >> 51); t[3] += c; t[2] &= FE_MASK51;
    c = (uint64_t)(t[3] >> 51); t[4] += c; t[3] &= FE_MASK51;
    c = (uint64_t)(t[4] >> 51); t[0] += (__int128)c * 19; t[4] &= FE_MASK51;
    c = (uint64_t)(t[0] >> 51); t[1] += c; t[0] &= FE_MASK51;

    h->v[0] = (uint64_t)t[0];
    h->v[1] = (uint64_t)t[1];
    h->v[2] = (uint64_t)t[2];
    h->v[3] = (uint64_t)t[3];
    h->v[4] = (uint64_t)t[4];
}

static void fe_sq(fe51 *h, const fe51 *f) { fe_mul(h, f, f); }

static void fe_mul_small(fe51 *h, const fe51 *f, uint64_t scalar) {
    __int128 t[5];
    for (int i = 0; i < 5; i++) t[i] = (__int128)f->v[i] * scalar;
    uint64_t c;
    for (int i = 0; i < 4; i++) {
        c = (uint64_t)(t[i] >> 51);
        t[i] &= FE_MASK51;
        t[i + 1] += c;
    }
    c = (uint64_t)(t[4] >> 51); t[0] += (__int128)c * 19; t[4] &= FE_MASK51;
    c = (uint64_t)(t[0] >> 51); t[1] += c; t[0] &= FE_MASK51;
    for (int i = 0; i < 5; i++) h->v[i] = (uint64_t)t[i];
}

// h = f^(p-2), i.e. 1/f for f != 0.
static void fe_invert(fe51 *h, const fe51 *f) {
    fe51 t0, t1, t2, t3;
    int i;
    fe_sq(&t0, f);                     // 2
    fe_sq(&t1, &t0);                   // 4
    fe_sq(&t1, &t1);                   // 8
    fe_mul(&t1, f, &t1);               // 9
    fe_mul(&t0, &t0, &t1);             // 11
    fe_sq(&t2, &t0);                   // 22
    fe_mul(&t1, &t1, &t2);             // 2^5 - 1
    fe_sq(&t2, &t1);
    for (i = 1; i < 5; i++) fe_sq(&t2, &t2);
    fe_mul(&t1, &t2, &t1);             // 2^10 - 1
    fe_sq(&t2, &t1);
    for (i = 1; i < 10; i++) fe_sq(&t2, &t2);
    fe_mul(&t2, &t2, &t1);             // 2^20 - 1
    fe_sq(&t3, &t2);
    for (i = 1; i < 20; i++) fe_sq(&t3, &t3);
    fe_mul(&t2, &t3, &t2);             // 2^40 - 1
    fe_sq(&t2, &t2);
    for (i = 1; i < 10; i++) fe_sq(&t2, &t2);
    fe_mul(&t1, &t2, &t1);             // 2^50 - 1
    fe_sq(&t2, &t1);
    for (i = 1; i < 50; i++) fe_sq(&t2, &t2);
    fe_mul(&t2, &t2, &t1);             // 2^100 - 1
    fe_sq(&t3, &t2);
    for (i = 1; i < 100; i++) fe_sq(&t3, &t3);
    fe_mul(&t2, &t3, &t2);             // 2^200 - 1
    fe_sq(&t2, &t2);
    for (i = 1; i < 50; i++) fe_sq(&t2, &t2);
    fe_mul(&t1, &t2, &t1);             // 2^250 - 1
    fe_sq(&t1, &t1);
    for (i = 1; i < 5; i++) fe_sq(&t1, &t1);
    fe_mul(h, &t1, &t0);               // 2^255 - 21
}

// h = f^((p-5)/8) = f^(2^252-3), used by point decompression.
static void fe_pow22523(fe51 *h, const fe51 *f) {
    fe51 t0, t1, t2;
    int i;
    fe_sq(&t0, f);
    fe_sq(&t1, &t0);
    fe_sq(&t1, &t1);
    fe_mul(&t1, f, &t1);
    fe_mul(&t0, &t0, &t1);
    fe_sq(&t0, &t0);
    fe_mul(&t0, &t1, &t0);             // 2^5 - 1
    fe_sq(&t1, &t0);
    for (i = 1; i < 5; i++) fe_sq(&t1, &t1);
    fe_mul(&t0, &t1, &t0);             // 2^10 - 1
    fe_sq(&t1, &t0);
    for (i = 1; i < 10; i++) fe_sq(&t1, &t1);
    fe_mul(&t1, &t1, &t0);             // 2^20 - 1
    fe_sq(&t2, &t1);
    for (i = 1; i < 20; i++) fe_sq(&t2, &t2);
    fe_mul(&t1, &t2, &t1);             // 2^40 - 1
    fe_sq(&t1, &t1);
    for (i = 1; i < 10; i++) fe_sq(&t1, &t1);
    fe_mul(&t0, &t1, &t0);             // 2^50 - 1
    fe_sq(&t1, &t0);
    for (i = 1; i < 50; i++) fe_sq(&t1, &t1);
    fe_mul(&t1, &t1, &t0);             // 2^100 - 1
    fe_sq(&t2, &t1);
    for (i = 1; i < 100; i++) fe_sq(&t2, &t2);
    fe_mul(&t1, &t2, &t1);             // 2^200 - 1
    fe_sq(&t1, &t1);
    for (i = 1; i < 50; i++) fe_sq(&t1, &t1);
    fe_mul(&t0, &t1, &t0);             // 2^250 - 1
    fe_sq(&t0, &t0);
    fe_sq(&t0, &t0);
    fe_mul(h, &t0, f);                 // 2^252 - 3
}

static bool fe_equals(const fe51 *f, const fe51 *g) {
    uint8_t a[32], b[32];
    fe_tobytes(a, f);
    fe_tobytes(b, g);
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static bool fe_is_odd(const fe51 *f) {
    uint8_t bytes[32];
    fe_tobytes(bytes, f);
    return (bytes[0] & 1) != 0;
}

// MARK: - Group arithmetic: extended coordinates on edwards25519

typedef struct { fe51 X, Y, Z, T; } ge;

static void ge_identity(ge *p) {
    p->X = FE_ZERO; p->Y = FE_ONE; p->Z = FE_ONE; p->T = FE_ZERO;
}

// Complete addition (a = -1 twisted Edwards). Handles doubling and the
// identity without a branch, which is what makes the scalar loop simple.
static void ge_add(ge *r, const ge *p, const ge *q) {
    fe51 t0, t1, A, B, C, D, E, F, G, H;

    fe_sub(&t0, &p->Y, &p->X);
    fe_sub(&t1, &q->Y, &q->X);
    fe_mul(&A, &t0, &t1);

    fe_add(&t0, &p->Y, &p->X);
    fe_add(&t1, &q->Y, &q->X);
    fe_mul(&B, &t0, &t1);

    fe_mul(&C, &p->T, &q->T);
    fe_mul(&C, &C, &FE_D2);

    fe_mul(&D, &p->Z, &q->Z);
    fe_add(&D, &D, &D);

    fe_sub(&E, &B, &A);
    fe_sub(&F, &D, &C);
    fe_add(&G, &D, &C);
    fe_add(&H, &B, &A);

    fe_mul(&r->X, &E, &F);
    fe_mul(&r->Y, &G, &H);
    fe_mul(&r->T, &E, &H);
    fe_mul(&r->Z, &F, &G);
}

// r = [scalar] p, scalar little-endian, `bits` bits used.
static void ge_scalarmult(ge *r, const uint8_t *scalar, size_t bits, const ge *p) {
    ge acc;
    ge_identity(&acc);
    for (size_t i = bits; i-- > 0; ) {
        ge_add(&acc, &acc, &acc);
        if ((scalar[i >> 3] >> (i & 7)) & 1) ge_add(&acc, &acc, p);
    }
    *r = acc;
}

static bool ge_decompress(ge *r, const uint8_t encoded[32]) {
    fe51 u, v, v3, x, check;
    uint8_t candidate[32];

    fe_frombytes(&r->Y, encoded);

    fe_sq(&u, &r->Y);          // y^2
    fe_mul(&v, &u, &FE_D);     // d*y^2
    fe_sub(&u, &u, &FE_ONE);   // u = y^2 - 1
    fe_add(&v, &v, &FE_ONE);   // v = d*y^2 + 1

    fe_sq(&v3, &v);
    fe_mul(&v3, &v3, &v);      // v^3
    fe_sq(&x, &v3);
    fe_mul(&x, &x, &v);        // v^7
    fe_mul(&x, &x, &u);        // u*v^7
    fe_pow22523(&x, &x);       // (u*v^7)^((p-5)/8)
    fe_mul(&x, &x, &v3);       // ^ * v^3
    fe_mul(&x, &x, &u);        // x = u v^3 (u v^7)^((p-5)/8)

    fe_sq(&check, &x);
    fe_mul(&check, &check, &v); // v*x^2

    if (!fe_equals(&check, &u)) {
        fe51 neg_u;
        fe_neg(&neg_u, &u);
        if (!fe_equals(&check, &neg_u)) return false;
        fe_mul(&x, &x, &FE_SQRTM1);
    }

    fe_tobytes(candidate, &x);
    if ((candidate[0] & 1) != (encoded[31] >> 7)) fe_neg(&x, &x);

    r->X = x;
    r->Z = FE_ONE;
    fe_mul(&r->T, &r->X, &r->Y);
    return true;
}

static bool ge_equals(const ge *p, const ge *q) {
    fe51 x1, x2, y1, y2;
    fe_mul(&x1, &p->X, &q->Z);
    fe_mul(&x2, &q->X, &p->Z);
    if (!fe_equals(&x1, &x2)) return false;
    fe_mul(&y1, &p->Y, &q->Z);
    fe_mul(&y2, &q->Y, &p->Z);
    return fe_equals(&y1, &y2);
}

// MARK: - Ed25519 verify

static bool sc_is_canonical(const uint8_t s[32]) {
    for (int i = 31; i >= 0; i--) {
        if (s[i] < GROUP_ORDER[i]) return true;
        if (s[i] > GROUP_ORDER[i]) return false;
    }
    return false; // exactly L is not canonical
}

bool zg_ed25519_verify(const uint8_t *message, size_t length,
                       const uint8_t sig[ZG_ED25519_SIG_LEN],
                       const uint8_t public_key[ZG_ED25519_KEY_LEN]) {
    static ge base;
    static bool base_ready = false;

    if (!sig || !public_key) return false;
    if (!sc_is_canonical(sig + 32)) return false;

    if (!base_ready) {
        if (!ge_decompress(&base, BASE_POINT_BYTES)) return false;
        base_ready = true;
    }

    ge A, R;
    if (!ge_decompress(&A, public_key)) return false;
    if (!ge_decompress(&R, sig)) return false;

    // h = SHA-512(R || A || M), used unreduced: A has order L, so [h]A and
    // [h mod L]A are the same point.
    uint8_t hash[ZG_SHA512_LEN];
    {
        ZGSHA512 ctx;
        zg_sha512_init(&ctx);
        zg_sha512_update(&ctx, sig, 32);
        zg_sha512_update(&ctx, public_key, 32);
        if (length > 0 && message) zg_sha512_update(&ctx, message, length);
        zg_sha512_final(&ctx, hash);
    }

    ge sB, hA, rhs;
    ge_scalarmult(&sB, sig + 32, 256, &base);
    ge_scalarmult(&hA, hash, 512, &A);

    ge_add(&rhs, &hA, &R);
    return ge_equals(&sB, &rhs);
}

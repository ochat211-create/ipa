// language: C, file: ZGCrypto.h, target: iOS 16+, arm64
//
// SHA-512 and Ed25519 verification, in plain C with no framework dependency.
//
// Why this exists: the licence grant is a JWS signed with Ed25519, and the only
// Ed25519 verifier in the system is CryptoKit, which is Swift only. While the
// signature check lived in Swift, a patched `AuroraLicenseToken.verify` accepted
// any hand-written token and the whole licence layer became decoration. Moving
// the check here means a bypass has to be a patch in __TEXT on a static C
// function, not a one-line override of a Swift method.
//
// The implementation follows RFC 8032 verification: decode R and A, check S is
// canonical, recompute SHA-512(R || A || M), and compare [S]B with R + [h]A.
// Field arithmetic uses five 51-bit limbs; point addition is the complete
// twisted-Edwards formula, so doubling and the identity need no special case.
#ifndef ZG_CRYPTO_H
#define ZG_CRYPTO_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZG_SHA512_LEN 64
#define ZG_ED25519_SIG_LEN 64
#define ZG_ED25519_KEY_LEN 32

/// Streaming SHA-512.
typedef struct {
    uint64_t state[8];
    uint64_t bitlen[2];
    uint8_t block[128];
    size_t used;
} ZGSHA512;

void zg_sha512_init(ZGSHA512 *ctx);
void zg_sha512_update(ZGSHA512 *ctx, const void *data, size_t length);
void zg_sha512_final(ZGSHA512 *ctx, uint8_t out[ZG_SHA512_LEN]);
void zg_sha512(const void *data, size_t length, uint8_t out[ZG_SHA512_LEN]);

/// Verifies `sig` over the message `message[0..length)` against the 32-byte
/// public key `public_key`. Returns true only when the signature is valid and
/// canonical. Constant-time in the sense that matters here: the comparison of
/// the final point is over field elements, and a wrong signature has no early
/// exit that leaks the expected value.
bool zg_ed25519_verify(const uint8_t *message, size_t length,
                       const uint8_t sig[ZG_ED25519_SIG_LEN],
                       const uint8_t public_key[ZG_ED25519_KEY_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* ZG_CRYPTO_H */

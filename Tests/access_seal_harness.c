// Host-side harness for the session access seal in ZGGate.c.
//
// It links the real ZGGate.c and ZGUtil.c, with `ZG_ACCESS_HARNESS` defined so
// the guard's own probe verdict is skipped: this test is about the seal, not
// about whether the host machine looks instrumented. Everything else — the HMAC,
// the epoch binding, the operation binding, the expiry rule, the constant-time
// compare — is the shipped code, unmodified.
//
// Build and run: python3 Tests/check_access_seal.py
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "ZGGuard.h"
#include "ZGInternal.h"
#include "ZGLicense.h"

// The units this suite deliberately does not link — ZGGuard.c (probes),
// ZGProbe.c and ZGLicense.c (entitlement) — are declared here in one place.
// `ZG_ACCESS_HARNESS` means "the guard's verdict about this machine is out of
// scope"; the seal is all that is under test.
//
// This used to be implicit: the sources list left these undefined and GNU ld
// dropped the unreferenced zg_gate_* functions under --gc-sections, so the link
// looked clean. ld64 keeps exported globals, so the same sources failed to link
// on macOS. Naming the stubs removes the dependence on linker behaviour and
// makes both hosts link the identical object set.
uint32_t zg_guard_seed(void) { return 0x5eed1234u; }

ZGSignal zg_guard_quick_probe(void) { return 0; }
ZGSignal zg_guard_signals(void) { return 0; }
bool zg_guard_hostile(void) { return false; }
ZGSignal zg_probe_self_image(uint8_t *count) {
    if (count) *count = 0;
    return 0;
}
// -1 is "this build carries no __TEXT baseline", which the gate treats as
// silence rather than as a modified binary.
int zg_text_state(void) { return -1; }

int32_t zg_license_evaluate(const char *jws,
                            const char *device_key_hash,
                            const char *build,
                            const char *nonce,
                            int64_t now_unix) {
    (void)jws;
    (void)device_key_hash;
    (void)build;
    (void)nonce;
    (void)now_unix;
    return ZGLicenseDenied;
}

static int failures = 0;

static void expect(const char *name, int condition) {
    if (condition) {
        printf("OK   %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

int main(void) {
    const char *token = "9f3c1a2b4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8";
    const char *hwid = "8a1f7c92-1d3b-4e45-9a2c-77bd0b6e5f10";
    const char *build = "b7d41c9e0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";
    int64_t future = (int64_t)time(NULL) + 86400;
    int64_t past = (int64_t)time(NULL) - 60;

    // 1. Nothing sealed yet.
    zg_access_clear();
    expect("empty state reports none", zg_access_state() == ZGAccessNone);
    expect("no token before a stamp", zg_access_open(ZGAccessOpVPN) == 0);
    expect("no allowance before a stamp", !zg_access_allow(ZGAccessOpPremium));
    expect("no remaining time before a stamp", zg_access_remaining() == 0);

    // 2. Refusals that must never seal.
    expect("null token refused", !zg_access_stamp(NULL, hwid, build, future));
    expect("null hwid refused", !zg_access_stamp(token, NULL, build, future));
    expect("null build refused", !zg_access_stamp(token, hwid, NULL, future));
    expect("empty token refused", !zg_access_stamp("", hwid, build, future));
    expect("expired session refused", !zg_access_stamp(token, hwid, build, past));
    expect("refused stamp leaves state empty", zg_access_state() == ZGAccessNone);

    // 3. A real stamp opens paid operations and tools.
    expect("stamp accepted", zg_access_stamp(token, hwid, build, future));
    expect("state is live", zg_access_state() == ZGAccessLive);
    expect("remaining is positive", zg_access_remaining() > 86000);

    ZGToken vpn = zg_access_open(ZGAccessOpVPN);
    expect("vpn token minted", vpn != 0);
    expect("vpn token verifies", zg_access_check(ZGAccessOpVPN, vpn));
    expect("vpn token does not verify as premium",
           !zg_access_check(ZGAccessOpPremium, vpn));
    expect("vpn token does not verify as tools",
           !zg_access_check(ZGAccessOpTools, vpn));
    expect("premium allowed", zg_access_allow(ZGAccessOpPremium));
    expect("tools allowed", zg_access_allow(ZGAccessOpTools));

    // 4. Tampering with a token must fail, including a single-bit flip.
    expect("flipped low bit rejected", !zg_access_check(ZGAccessOpVPN, vpn ^ 1ull));
    expect("flipped high bit rejected", !zg_access_check(ZGAccessOpVPN, vpn ^ (1ull << 63)));
    expect("zero token rejected", !zg_access_check(ZGAccessOpVPN, 0));
    expect("zero op rejected", !zg_access_check(0, vpn));
    expect("unknown op rejected", !zg_access_check(99, vpn));

    // 5. Re-stamping rotates the epoch: a token minted before it must not verify.
    expect("second stamp accepted", zg_access_stamp(token, hwid, build, future + 1));
    expect("token from the previous epoch rejected",
           !zg_access_check(ZGAccessOpVPN, vpn));
    ZGToken fresh = zg_access_open(ZGAccessOpVPN);
    expect("fresh token minted after re-stamp", fresh != 0 && fresh != vpn);
    expect("fresh token verifies", zg_access_check(ZGAccessOpVPN, fresh));

    // 6. Different hardware id or build must not re-use a seal issued for this
    // one: the seal is bound to them, so the token changes.
    ZGToken bound = zg_access_open(ZGAccessOpPremium);
    expect("bound token verifies", zg_access_check(ZGAccessOpPremium, bound));
    expect("stamp with another hwid accepted", zg_access_stamp(token, "other-hwid", build, future));
    expect("token from the other hwid rejected",
           !zg_access_check(ZGAccessOpPremium, bound));

    // 7. Clearing closes everything.
    zg_access_clear();
    expect("clear drops the state", zg_access_state() == ZGAccessNone);
    expect("clear refuses paid operations", !zg_access_allow(ZGAccessOpVPN));
    expect("clear zeroes the remaining time", zg_access_remaining() == 0);

    if (failures == 0) {
        printf("ACCESS_SEAL_OK\n");
        return 0;
    }
    printf("ACCESS_SEAL_FAILED %d\n", failures);
    return 1;
}

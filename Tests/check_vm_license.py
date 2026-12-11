#!/usr/bin/env python3
"""
check_vm_license.py — proves the entitlement program behaves like a policy.

What it checks
--------------
  1. the generated image loads and authenticates (ZGVM.c tag check)
  2. a correctly signed grant is accepted for every whitelisted tier
  3. every mandatory binding is actually mandatory: flip one claim at a time
     (iss, aud, sub, build, nonce, signature) and the verdict must be deny
  4. the clock rules: a token from the future is denied, an expired token gets
     grace inside the 14 day window and deny outside it
  5. tier is not part of the decision: an unknown or missing tier changes nothing
  6. the trust key in ZGLicense.c matches AuroraLicenseTrust.publicKeyBase64URL

It compiles the real C sources for the host, with a scratch Ed25519 key injected
through -DZG_LICENSE_TEST_KEY. Nothing here needs a Mac or a device.

Run: python3 Tests/check_vm_license.py
"""

import base64
import hashlib
import os
import random
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GUARD = os.path.join(ROOT, "ThreeOneOSSix", "Protection", "Guard")
VMT = os.path.join(ROOT, "tools", "zaka-vm")
PROGRAM = os.path.join(VMT, "programs", "entitlement.zvm")

ISSUER = "aurora-manager"
AUDIENCE = "com.aurora.ios"
DEVICE = "9f2c" + "a1" * 30
BUILD = "b7d41c9e" + "0f" * 28
NONCE = "3c" * 32
NOW = 1_800_000_000


# ---------------------------------------------------------------- ed25519
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
I = pow(2, (P - 1) // 4, P)


def _invert(x):
    return pow(x, P - 2, P)


def _recover_x(y, sign):
    xx = (y * y - 1) * _invert(D * y * y + 1) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = x * I % P
    if (x * x - xx) % P != 0:
        return None
    if x % 2 != sign:
        x = P - x
    return x


BY = 4 * _invert(5) % P
B = (_recover_x(BY, 0), BY)


def _add(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    k = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + x2 * y1) * _invert(1 + k) % P,
            (y1 * y2 + x1 * x2) * _invert(1 - k) % P)


def _mul(point, scalar):
    result = (0, 1)
    while scalar > 0:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _encode(point):
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _sha512(data):
    return hashlib.sha512(data).digest()


def public_key(secret):
    digest = _sha512(secret)
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return _encode(_mul(B, scalar))


def sign(secret, public, message):
    digest = _sha512(secret)
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    nonce = int.from_bytes(_sha512(digest[32:] + message), "little") % L
    r = _mul(B, nonce)
    challenge = int.from_bytes(_sha512(_encode(r) + public + message), "little") % L
    s = (nonce + challenge * scalar) % L
    return _encode(r) + s.to_bytes(32, "little")


def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def make_jws(secret, claims, header_secret=None):
    header = b64url(b'{"alg":"EdDSA","typ":"JWT"}')
    import json
    payload = b64url(json.dumps(claims, separators=(",", ":")).encode())
    message = f"{header}.{payload}".encode()
    signature = sign(header_secret or secret, public_key(header_secret or secret), message)
    return f"{header}.{payload}.{b64url(signature)}"


# ---------------------------------------------------------------- harness

def build_harness(workdir, public):
    key_macro = ",".join(f"0x{b:02x}" for b in public)
    binary = os.path.join(workdir, "harness")
    sources = [
        os.path.join(HERE, "vm_license_harness.c"),
        os.path.join(GUARD, "ZGVM.c"),
        os.path.join(GUARD, "ZGLicense.c"),
        os.path.join(GUARD, "ZGCrypto.c"),
    ]
    compiler = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not compiler:
        raise SystemExit("no C compiler available")
    command = [compiler, "-std=c11", "-O2", "-Wall", "-Wextra",
               "-Wno-unused-function",
               f"-DZG_LICENSE_TEST_KEY={key_macro}",
               f"-I{GUARD}"] + sources + ["-o", binary]
    if sys.platform == "darwin":
        command.extend(["-framework", "CoreFoundation"])
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr)
        raise SystemExit("harness did not compile")
    return binary


def pack_image(workdir, seed):
    """Rebuild the image from source with this seed, exactly as a release does."""
    image = os.path.join(workdir, f"Aurora-{seed}.zvm")
    map_out = os.path.join(workdir, f"zgvm_map_{seed}.h")
    result = subprocess.run(
        [sys.executable, os.path.join(VMT, "pack.py"), "--seed", str(seed),
         "--program", PROGRAM, "--map-out", map_out, "--image-out", image],
        capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr)
        raise SystemExit("pack.py failed")
    return image


def run_cases(binary, image, cases):
    env = dict(os.environ)
    env["ZG_ZVM_PATH"] = image
    payload = "".join(
        f"{case[0]}|{DEVICE}|{BUILD}|{NONCE}|{case[1]}\n" for case in cases)
    result = subprocess.run([binary], input=payload, capture_output=True,
                            text=True, env=env)
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    if not lines or not lines[0].startswith("LOADED"):
        print(result.stdout)
        print(result.stderr)
        raise SystemExit("program failed to load")
    verdicts = lines[1:]
    if len(verdicts) != len(cases):
        raise SystemExit(f"expected {len(cases)} verdicts, got {len(verdicts)}")
    return [int(value) for value in verdicts]


def main():
    random.seed(20261211)
    secret = bytes(random.getrandbits(8) for _ in range(32))
    public = public_key(secret)

    workdir = tempfile.mkdtemp(prefix="zgvm-")
    try:
        binary = build_harness(workdir, public)
        image = pack_image(workdir, 20261211)

        base = {
            "iss": ISSUER, "aud": AUDIENCE, "sub": DEVICE,
            "build": BUILD, "nonce": NONCE, "tier": "pro",
            "iat": NOW - 30, "exp": NOW + 3600,
        }

        def claim(**overrides):
            value = dict(base)
            value.update(overrides)
            return value

        cases = []

        # accepted tiers
        for tier in ("pro", "premium", "lifetime", "trial"):
            cases.append((make_jws(secret, claim(tier=tier)), NOW, 1, f"tier {tier}"))

        # one broken binding at a time
        cases.append((make_jws(secret, claim(iss="evil-manager")), NOW, 0, "wrong issuer"))
        cases.append((make_jws(secret, claim(aud="com.other.app")), NOW, 0, "wrong audience"))
        cases.append((make_jws(secret, claim(sub="aa" * 32)), NOW, 0, "wrong device"))
        cases.append((make_jws(secret, claim(build="00" * 32)), NOW, 0, "wrong build"))
        cases.append((make_jws(secret, claim(nonce="ff" * 32)), NOW, 0, "wrong nonce"))
        # tier is not part of the decision (see the comment in entitlement.zvm):
        # an unknown tier name, or no tier at all, must not change the verdict.
        cases.append((make_jws(secret, claim(tier="admin")), NOW, 1, "unlisted tier ignored"))
        without_tier = claim()
        without_tier.pop("tier")
        cases.append((make_jws(secret, without_tier), NOW, 1, "missing tier ignored"))

        # signed by a different key
        other = bytes(random.getrandbits(8) for _ in range(32))
        cases.append((make_jws(other, claim()), NOW, 0, "foreign signature"))

        # clock: future token beyond the 120 s allowance
        cases.append((make_jws(secret, claim(iat=NOW + 600)), NOW, 0, "iat in the future"))
        cases.append((make_jws(secret, claim(iat=NOW + 60)), NOW, 1, "iat inside skew"))

        # expiry: grace window is 14 days
        cases.append((make_jws(secret, claim(exp=NOW - 60)), NOW, 2, "expired, inside grace"))
        cases.append((make_jws(secret, claim(exp=NOW - 13 * 86400)), NOW, 2, "13 days stale"))
        cases.append((make_jws(secret, claim(exp=NOW - 15 * 86400)), NOW, 0, "expired past grace"))

        # malformed input must deny, not crash
        cases.append(("not-a-jws", NOW, 0, "garbage"))
        cases.append((make_jws(secret, claim()) + ".extra", NOW, 0, "too many segments"))

        # tampered payload: same signature, edited claim
        good = make_jws(secret, claim())
        head, mid, sig = good.split(".")
        tampered = b64url(base64.urlsafe_b64decode(mid + "=" * (-len(mid) % 4))
                          .replace(b'"tier":"pro"', b'"tier":"zzz"'))
        cases.append((f"{head}.{tampered}.{sig}", NOW, 0, "tampered payload"))

        verdicts = run_cases(binary, image, cases)

        failures = []
        for (_, _, expected, name), got in zip(cases, verdicts):
            if got != expected:
                failures.append(f"  {name}: expected {expected}, got {got}")

        # the shipped map and image must agree with each other
        shipped_image = os.path.join(GUARD, "Aurora.zvm")
        shipped_map = os.path.join(GUARD, "zgvm_map.h")
        if not os.path.exists(shipped_image) or not os.path.exists(shipped_map):
            failures.append("  shipped Aurora.zvm / zgvm_map.h missing")
        elif open(shipped_image, "rb").read() != open(image, "rb").read():
            # Rebuilding from the same seed must reproduce the shipped image.
            # If it does not, the committed asset is stale and the policy in the
            # repository is not the policy in the app.
            failures.append("  shipped Aurora.zvm does not match a rebuild of entitlement.zvm")

        # the C trust key must match the Swift constant
        swift = open(os.path.join(ROOT, "ThreeOneOSSix", "helpers",
                                  "AuroraLicenseTrust.swift"), encoding="utf-8").read()
        start = swift.index('publicKeyBase64URL = "') + len('publicKeyBase64URL = "')
        end = swift.index('"', start)
        expected_key = base64.urlsafe_b64decode(swift[start:end] + "==")
        c_source = open(os.path.join(GUARD, "ZGLicense.c"), encoding="utf-8").read()
        # Skip the test-macro branch and read the real constant.
        block = c_source[c_source.index("static const uint8_t kZGTrustKey"):]
        if "#else" in block:
            block = block[block.index("#else"):]
        block = block[block.index("{"):block.index("};")]
        c_key = bytes(int(token, 16) for token in
                      __import__("re").findall(r"0x([0-9a-fA-F]{2})", block))
        if c_key != expected_key:
            failures.append("  trust key differs between ZGLicense.c and AuroraLicenseTrust.swift")

        if failures:
            print("VM_LICENSE_FAIL")
            print("\n".join(failures))
            return 1

        print(f"VM_LICENSE_OK  ({len(cases)} cases)")
        return 0
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

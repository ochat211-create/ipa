#!/usr/bin/env python3
"""
check_access_seal.py — proves the session seal actually gates paid operations.

The app no longer asks Swift `isAuthenticated` before a paid call: it asks
ZGGate.c for an operation token, and that token is minted only while a
server-confirmed session is sealed. This test compiles the real ZGGate.c and
ZGUtil.c for the host and drives the seal directly:

  * nothing is open before a stamp
  * NULL / empty / already-expired sessions cannot seal
  * a live seal opens VPN, premium and tool operations
  * a token is bound to its operation, its epoch and its exact bits
  * re-stamping rotates the epoch, so an old token stops verifying
  * a seal issued for one hwid does not carry over to another
  * clear() closes everything

`ZG_ACCESS_HARNESS` only skips the guard's own probe verdict — the probes are
about the machine, this test is about the seal. The HMAC, epoch, expiry and
constant-time compare are the shipped code.

Run: python3 Tests/check_access_seal.py
"""

import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GUARD = os.path.join(ROOT, "ThreeOneOSSix", "Protection", "Guard")
HARNESS = os.path.join(HERE, "access_seal_harness.c")

SOURCES = [
    os.path.join(GUARD, "ZGGate.c"),
    os.path.join(GUARD, "ZGUtil.c"),
    HARNESS,
]


def build(workdir):
    compiler = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not compiler:
        raise SystemExit("no C compiler available")
    binary = os.path.join(workdir, "access_seal")
    command = [
        compiler, "-std=gnu11", "-O1", "-Wall", "-Wextra",
        "-Wno-unused-function", "-Werror=implicit-function-declaration",
        "-DZG_ACCESS_HARNESS=1",
        f"-I{GUARD}",
    ]
    # No --gc-sections / -dead_strip: those differ between GNU ld and ld64, and
    # gc-sections used to mask a missing symbol by dropping the unreferenced
    # function that referenced it. Both hosts now link the same object set.
    command += SOURCES + ["-o", binary]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr)
        raise SystemExit("harness did not compile")
    return binary


def main():
    with tempfile.TemporaryDirectory() as workdir:
        binary = build(workdir)
        result = subprocess.run([binary], capture_output=True, text=True)
        output = result.stdout.strip()
        print(output)
        if result.stderr.strip():
            print(result.stderr, file=sys.stderr)
        if result.returncode != 0 or "ACCESS_SEAL_OK" not in output:
            raise SystemExit("ACCESS_SEAL_FAILED")
        checked = sum(1 for line in output.splitlines() if line.startswith("OK "))
        print(f"ACCESS_SEAL_OK {checked} cases")


if __name__ == "__main__":
    main()

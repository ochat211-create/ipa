#!/usr/bin/env python3
"""Fail the build if a licence endpoint is still readable in the binary.

The endpoints are XOR-sealed in ZGGate.c. This decodes that same table and
asserts none of the plaintext appears anywhere in the shipped Mach-O, which is
the property that matters: `strings` on the image must not name the licence host.

    python3 scripts/check_sealed_endpoints.py Payload/Aurora.app/Aurora
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCE = ROOT / "ThreeOneOSSix/Protection/Guard/ZGGate.c"
BLOCK = re.compile(r"static const uint8_t kSealedRuntime\[\] = \{(.*?)\};", re.S)
BYTE = re.compile(r"0x([0-9a-fA-F]{2})")


def key(index: int) -> int:
    return (0x27 + index * 11) & 0xFF


def decode() -> list[bytes]:
    match = BLOCK.search(SOURCE.read_text())
    if not match:
        raise SystemExit("sealed runtime table not found in ZGGate.c")
    payload = bytes(int(value, 16) for value in BYTE.findall(match.group(1)))
    plain = bytes(byte ^ key(index) for index, byte in enumerate(payload))
    return [word for word in plain.split(b"\x00") if word]


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_sealed_endpoints.py <mach-o binary>")
    binary = pathlib.Path(sys.argv[1]).read_bytes()
    endpoints = decode()
    if not endpoints:
        raise SystemExit("sealed runtime table is empty")
    leaked = [endpoint for endpoint in endpoints if endpoint in binary]
    if leaked:
        for endpoint in leaked:
            print(f"FAIL: endpoint still in plaintext: {endpoint.decode(errors='replace')}")
        return 1
    print(f"PASS: {len(endpoints)} sealed endpoint(s), none present in plaintext")
    return 0


if __name__ == "__main__":
    sys.exit(main())
